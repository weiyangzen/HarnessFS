#include <harnessfs/client/core/core.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>

namespace harnessfs::client::core {
namespace {

#ifdef O_DIRECT
inline constexpr int kDirectOpenFlag = O_DIRECT;
#else
inline constexpr int kDirectOpenFlag = 040000;
#endif

int normalized_error(int number) noexcept { return number > 0 ? number : EIO; }

int cluster_err_to_errno(const platform::cluster::ClusterError& err) noexcept {
  if (err.sys_errno > 0) return err.sys_errno;
  using E = platform::cluster::ClusterErrc;
  switch (err.code) {
    case E::none: return 0;
    case E::invalid_argument: return EINVAL;
    case E::permission_denied: return EPERM;
    case E::access_denied:
    case E::unauthenticated: return EACCES;
    case E::stale_handle:
    case E::stale_epoch: return ESTALE;
    case E::not_found: return ENOENT;
    case E::already_exists:
    case E::conflict: return EEXIST;
    case E::not_a_directory: return ENOTDIR;
    case E::is_a_directory: return EISDIR;
    case E::read_only_fs: return EROFS;
    case E::overflow: return EOVERFLOW;
    case E::no_space: return ENOSPC;
    case E::name_too_long: return ENAMETOOLONG;
    case E::too_big: return E2BIG;
    case E::no_data: return ENODATA;
    case E::not_supported: return EOPNOTSUPP;
    case E::busy: return EBUSY;
    case E::unavailable: return EAGAIN;
    case E::io_error:
    case E::crypto_error: return EIO;
  }
  return EIO;
}

int port_err_to_errno(const platform::ports::PortError& err) noexcept {
  using E = platform::ports::PortErrc;
  if (err.code == E::overloaded || err.code == E::unavailable ||
      err.code == E::quorum_unavailable) {
    return EAGAIN;
  }
  if (err.sys_errno > 0) return err.sys_errno;
  switch (err.code) {
    case E::none: return 0;
    case E::invalid_argument: return EINVAL;
    case E::not_found: return ENOENT;
    case E::already_exists:
    case E::replay_detected:
    case E::conflict: return EEXIST;
    case E::deadline_exceeded: return ETIMEDOUT;
    case E::cancelled: return ECANCELED;
    case E::stale_epoch:
    case E::stale_term: return ESTALE;
    case E::permission_denied:
    case E::unauthenticated:
    case E::revoked_key:
    case E::key_role_violation: return EACCES;
    case E::unsupported_feature: return ENOTSUP;
    case E::no_space:
    case E::repair_reserve_protected: return ENOSPC;
    case E::corrupt_data:
    case E::checksum_mismatch:
    case E::insufficient_shards:
    case E::io_error: return EIO;
    case E::internal_error: return EFAULT;
    case E::overloaded:
    case E::unavailable:
    case E::quorum_unavailable: return EAGAIN;
  }
  return EIO;
}

int validate_open_flags(int flags) noexcept {
  const int access = flags & O_ACCMODE;
  if (access != O_RDONLY && access != O_WRONLY && access != O_RDWR) return EINVAL;
  if ((flags & O_TRUNC) != 0 && access == O_RDONLY) return EINVAL;
#ifdef O_TMPFILE
  if ((flags & O_TMPFILE) == O_TMPFILE) return EOPNOTSUPP;
#endif
#ifdef O_DIRECTORY
  if ((flags & O_DIRECTORY) != 0) return ENOTDIR;
#endif
#ifdef O_PATH
  if ((flags & O_PATH) != 0) return EOPNOTSUPP;
#endif
  int supported = O_ACCMODE | O_APPEND | O_TRUNC | O_NONBLOCK | kDirectOpenFlag;
#ifdef __linux__
  supported |= 0100000 | 0x20;
#endif
#ifdef O_SYNC
  supported |= O_SYNC;
#endif
#ifdef O_DSYNC
  supported |= O_DSYNC;
#endif
#ifdef O_CLOEXEC
  supported |= O_CLOEXEC;
#endif
#ifdef O_LARGEFILE
  supported |= O_LARGEFILE;
#endif
  return (flags & ~supported) == 0 ? 0 : EOPNOTSUPP;
}

bool synchronous(int flags) noexcept {
  int mask = 0;
#ifdef O_SYNC
  mask |= O_SYNC;
#endif
#ifdef O_DSYNC
  mask |= O_DSYNC;
#endif
  return (flags & mask) != 0;
}

platform::cluster::CallerIdentity default_caller() noexcept {
  return platform::cluster::CallerIdentity{0U, 0U, {}};
}

platform::cluster::InodeAuthMetadata to_auth_meta(const Inode& inode) noexcept {
  platform::cluster::InodeAuthMetadata meta{};
  meta.ino = inode.number;
  meta.kind = S_ISDIR(inode.mode)
                  ? platform::cluster::InodeKind::directory
                  : (S_ISLNK(inode.mode)
                         ? platform::cluster::InodeKind::symlink
                         : platform::cluster::InodeKind::regular);
  meta.mode = inode.mode & platform::cluster::kModePermMask;
  meta.uid = inode.uid;
  meta.gid = inode.gid;
  return meta;
}

platform::cluster::AccessMask access_mask_from_posix(int posix_mask) noexcept {
  using M = platform::cluster::AccessMask;
  M out = M::none;
  if ((posix_mask & 4) != 0) out = out | M::read;
  if ((posix_mask & 2) != 0) out = out | M::write;
  if ((posix_mask & 1) != 0) out = out | M::execute;
  return out;
}

Inode from_shadow_attr(const platform::cluster::ShadowInodeAttr& attr) noexcept {
  return Inode{attr.ino,     attr.generation, 1ULL,        attr.size,
               attr.mode,    attr.uid,        attr.gid,    attr.links,
               0ULL,         (attr.size + 511ULL) / 512ULL, attr.atime_ns,
               attr.mtime_ns, attr.ctime_ns};
}

Inode from_metadata_view(
    const platform::ports::InodeMetadataView& view) noexcept {
  return Inode{view.ino,
               view.inode_gen,
               view.data_gen == 0 ? 1ULL : view.data_gen,
               view.size_bytes,
               view.mode,
               view.uid,
               view.gid,
               1U,
               0ULL,
               (view.size_bytes + 511ULL) / 512ULL,
               0,
               0,
               0};
}

class ScopedBudgetReservation final {
 public:
  ScopedBudgetReservation(platform::ports::MetricsAndBudgetPort* port,
                          std::size_t bytes) noexcept
      : port_(port), bytes_(bytes) {
    if (port_ != nullptr && bytes_ > 0) {
      const auto st = port_->memory_budget().try_reserve_bytes(bytes_);
      if (!st.ok()) {
        error_ = port_err_to_errno(st.error());
        port_ = nullptr;
        bytes_ = 0;
      }
    }
  }
  ~ScopedBudgetReservation() {
    if (port_ != nullptr && bytes_ > 0) {
      port_->memory_budget().release_bytes(bytes_);
    }
  }
  ScopedBudgetReservation(const ScopedBudgetReservation&) = delete;
  ScopedBudgetReservation& operator=(const ScopedBudgetReservation&) = delete;
  [[nodiscard]] int error() const noexcept { return error_; }

 private:
  platform::ports::MetricsAndBudgetPort* port_{nullptr};
  std::size_t bytes_{0};
  int error_{0};
};

class ScopedLatencyObserver final {
 public:
  ScopedLatencyObserver(platform::ports::MetricsAndBudgetPort* port,
                        platform::ports::WorkloadKind kind) noexcept
      : port_(port),
        kind_(kind),
        start_(port != nullptr ? std::chrono::steady_clock::now()
                               : std::chrono::steady_clock::time_point{}) {}
  void add_bytes(std::uint64_t logical) noexcept { logical_bytes_ += logical; }
  ~ScopedLatencyObserver() {
    if (port_ == nullptr) return;
    const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                             std::chrono::steady_clock::now() - start_)
                             .count();
    const std::uint64_t ns = elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 1ULL;
    (void)port_->metrics().observe_workload(kind_, ns, logical_bytes_,
                                            logical_bytes_);
  }

 private:
  platform::ports::MetricsAndBudgetPort* port_{nullptr};
  platform::ports::WorkloadKind kind_;
  std::chrono::steady_clock::time_point start_;
  std::uint64_t logical_bytes_{0};
};

}  // namespace

struct InodeCache::Impl {
  using Clock = std::chrono::steady_clock;
  struct CachedInode {
    Inode inode{};
    Clock::time_point expires_at{Clock::time_point::max()};
  };
  struct DentryKey {
    std::uint64_t parent{};
    std::string name;
    bool operator==(const DentryKey&) const = default;
  };
  struct DentryKeyHash {
    std::size_t operator()(const DentryKey& key) const noexcept {
      const std::size_t h1 = std::hash<std::uint64_t>{}(key.parent);
      const std::size_t h2 = std::hash<std::string>{}(key.name);
      return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
    }
  };
  struct DentryValue {
    std::uint64_t inode{};
    std::uint64_t generation{};
    Clock::time_point expires_at{Clock::time_point::max()};
  };

  static Clock::time_point deadline_from_ttl(
      std::optional<std::uint64_t> ttl_ns) noexcept {
    if (!ttl_ns.has_value()) return Clock::time_point::max();
    if (*ttl_ns == 0ULL) return Clock::time_point::min();
    const auto now = Clock::now();
    const auto max_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            Clock::time_point::max() - now).count();
    if (max_ns <= 0 || *ttl_ns >= static_cast<std::uint64_t>(max_ns)) return Clock::time_point::max();
    return now + std::chrono::nanoseconds(static_cast<std::int64_t>(*ttl_ns));
  }

  static bool is_expired(Clock::time_point expires_at,
                         Clock::time_point now) noexcept {
    return expires_at != Clock::time_point::max() && now >= expires_at;
  }

  void erase_dentries_for_inode(std::uint64_t inode) {
    for (auto it = dentries.begin(); it != dentries.end();) {
      if (it->second.inode == inode) {
        it = dentries.erase(it);
      } else {
        ++it;
      }
    }
  }

  mutable std::shared_mutex mutex;
  std::uint64_t invalidation_epoch{1};
  std::unordered_map<std::uint64_t, CachedInode> entries;
  std::unordered_map<DentryKey, DentryValue, DentryKeyHash> dentries;
  std::unordered_map<std::uint64_t, std::uint64_t> nlookups;
};

InodeCache::InodeCache() : impl_(std::make_shared<Impl>()) {}
InodeCache::~InodeCache() = default;

Error InodeCache::remember(const Inode& inode) {
  return remember(inode, std::nullopt);
}

Error InodeCache::remember(const Inode& inode,
                           std::optional<std::uint64_t> ttl_ns,
                           std::optional<std::uint64_t> expected_epoch,
                           bool is_mutation) {
  if (inode.number == 0 || inode.generation == 0 || inode.data_generation == 0) {
    return {EINVAL};
  }
  const auto deadline = Impl::deadline_from_ttl(ttl_ns);
  std::unique_lock lock(impl_->mutex);
  if (expected_epoch.has_value() && *expected_epoch != impl_->invalidation_epoch) {
    if (is_mutation) {
      impl_->entries.erase(inode.number);
      ++impl_->invalidation_epoch;
    }
    return {ESTALE};
  }
  auto found = impl_->entries.find(inode.number);
  if (found != impl_->entries.end() &&
      (inode.generation < found->second.inode.generation ||
       (inode.generation == found->second.inode.generation &&
        inode.data_generation < found->second.inode.data_generation))) {
    return {ESTALE};
  }
  impl_->entries.insert_or_assign(inode.number,
                                  Impl::CachedInode{inode, deadline});
  if (is_mutation) ++impl_->invalidation_epoch;
  return {};
}

Error InodeCache::remember_dentry(std::uint64_t parent, std::string_view name,
                                  const Inode& inode,
                                  std::optional<std::uint64_t> ttl_ns,
                                  std::optional<std::uint64_t> expected_epoch,
                                  bool is_mutation) {
  if (parent == 0 || name.empty() || inode.number == 0 ||
      inode.generation == 0 || inode.data_generation == 0) {
    return {EINVAL};
  }
  const auto deadline = Impl::deadline_from_ttl(ttl_ns);
  std::unique_lock lock(impl_->mutex);
  if (expected_epoch.has_value() &&
      *expected_epoch != impl_->invalidation_epoch) {
    if (is_mutation) {
      impl_->entries.erase(inode.number);
      impl_->dentries.erase(Impl::DentryKey{parent, std::string(name)});
      ++impl_->invalidation_epoch;
    }
    return {ESTALE};
  }
  auto found = impl_->entries.find(inode.number);
  if (found != impl_->entries.end() &&
      (inode.generation < found->second.inode.generation ||
       (inode.generation == found->second.inode.generation &&
        inode.data_generation < found->second.inode.data_generation))) {
    return {ESTALE};
  }
  impl_->entries.insert_or_assign(inode.number,
                                  Impl::CachedInode{inode, deadline});
  impl_->dentries.insert_or_assign(
      Impl::DentryKey{parent, std::string(name)},
      Impl::DentryValue{inode.number, inode.generation, deadline});
  if (is_mutation) ++impl_->invalidation_epoch;
  return {};
}

Error InodeCache::invalidate_entry_and_remember(
    std::uint64_t parent, std::string_view name, const Inode& inode,
    std::optional<std::uint64_t> ttl_ns, std::uint64_t expected_epoch) {
  if (parent == 0 || name.empty() || inode.number == 0 ||
      inode.generation == 0 || inode.data_generation == 0) {
    return {EINVAL};
  }
  const auto deadline = Impl::deadline_from_ttl(ttl_ns);
  std::unique_lock lock(impl_->mutex);
  impl_->dentries.erase(Impl::DentryKey{parent, std::string(name)});
  if (expected_epoch != impl_->invalidation_epoch) {
    impl_->entries.erase(inode.number);
    ++impl_->invalidation_epoch;
    return {ESTALE};
  }
  auto found = impl_->entries.find(inode.number);
  if (found != impl_->entries.end() &&
      (inode.generation < found->second.inode.generation ||
       (inode.generation == found->second.inode.generation &&
        inode.data_generation < found->second.inode.data_generation))) {
    ++impl_->invalidation_epoch;
    return {ESTALE};
  }
  impl_->entries.insert_or_assign(inode.number,
                                  Impl::CachedInode{inode, deadline});
  ++impl_->invalidation_epoch;
  return {};
}

std::uint64_t InodeCache::invalidation_epoch() const noexcept {
  std::shared_lock lock(impl_->mutex);
  return impl_->invalidation_epoch;
}

Result<Inode> InodeCache::find(std::uint64_t inode,
                               std::uint64_t generation) const {
  const auto now = Impl::Clock::now();
  std::shared_lock lock(impl_->mutex);
  auto found = impl_->entries.find(inode);
  if (found == impl_->entries.end()) return Result<Inode>::failure(ENOENT);
  if (found->second.inode.generation != generation) {
    return Result<Inode>::failure(ESTALE);
  }
  if (Impl::is_expired(found->second.expires_at, now)) {
    return Result<Inode>::failure(ENOENT);
  }
  return Result<Inode>::success(found->second.inode);
}

Result<Inode> InodeCache::find_latest(std::uint64_t inode) const {
  const auto now = Impl::Clock::now();
  std::shared_lock lock(impl_->mutex);
  auto found = impl_->entries.find(inode);
  if (found == impl_->entries.end() ||
      Impl::is_expired(found->second.expires_at, now)) {
    return Result<Inode>::failure(ENOENT);
  }
  return Result<Inode>::success(found->second.inode);
}

Result<Inode> InodeCache::find_entry(std::uint64_t parent,
                                     std::string_view name) const {
  const auto now = Impl::Clock::now();
  std::shared_lock lock(impl_->mutex);
  const auto dentry =
      impl_->dentries.find(Impl::DentryKey{parent, std::string(name)});
  if (dentry == impl_->dentries.end() ||
      Impl::is_expired(dentry->second.expires_at, now)) {
    return Result<Inode>::failure(ENOENT);
  }
  const auto found = impl_->entries.find(dentry->second.inode);
  if (found == impl_->entries.end() ||
      Impl::is_expired(found->second.expires_at, now)) {
    return Result<Inode>::failure(ENOENT);
  }
  if (found->second.inode.generation != dentry->second.generation) {
    return Result<Inode>::failure(ESTALE);
  }
  return Result<Inode>::success(found->second.inode);
}

void InodeCache::invalidate(std::uint64_t inode, std::uint64_t generation) {
  std::unique_lock lock(impl_->mutex);
  auto found = impl_->entries.find(inode);
  if (found != impl_->entries.end() &&
      found->second.inode.generation == generation) {
    impl_->entries.erase(found);
    impl_->erase_dentries_for_inode(inode);
    ++impl_->invalidation_epoch;
  }
}

void InodeCache::invalidate_inode(std::uint64_t inode) {
  std::unique_lock lock(impl_->mutex);
  impl_->entries.erase(inode);
  impl_->erase_dentries_for_inode(inode);
  ++impl_->invalidation_epoch;
}

void InodeCache::invalidate_entry(std::uint64_t parent, std::string_view name) {
  std::unique_lock lock(impl_->mutex);
  impl_->dentries.erase(Impl::DentryKey{parent, std::string(name)});
  ++impl_->invalidation_epoch;
}

void InodeCache::record_lookup(std::uint64_t inode, std::uint64_t count) {
  if (inode == 0 || count == 0) return;
  std::unique_lock lock(impl_->mutex);
  impl_->nlookups[inode] += count;
}

std::uint64_t InodeCache::forget(std::uint64_t inode, std::uint64_t nlookup) {
  std::unique_lock lock(impl_->mutex);
  auto it = impl_->nlookups.find(inode);
  if (it == impl_->nlookups.end()) {
    impl_->entries.erase(inode);
    impl_->erase_dentries_for_inode(inode);
    ++impl_->invalidation_epoch;
    return 0;
  }
  if (nlookup >= it->second) {
    impl_->nlookups.erase(it);
    impl_->entries.erase(inode);
    impl_->erase_dentries_for_inode(inode);
    ++impl_->invalidation_epoch;
    return 0;
  }
  it->second -= nlookup;
  return it->second;
}

std::uint64_t InodeCache::nlookup_count(std::uint64_t inode) const noexcept {
  std::shared_lock lock(impl_->mutex);
  const auto it = impl_->nlookups.find(inode);
  return it == impl_->nlookups.end() ? 0ULL : it->second;
}

void InodeCache::clear() {
  std::unique_lock lock(impl_->mutex);
  impl_->entries.clear();
  impl_->dentries.clear();
  impl_->nlookups.clear();
  ++impl_->invalidation_epoch;
}

std::size_t InodeCache::size() const noexcept {
  std::shared_lock lock(impl_->mutex);
  return impl_->entries.size();
}

Request::Request(std::uint64_t id, std::unique_ptr<ReplySink> sink) noexcept
    : id_(id), sink_(std::move(sink)) {}

Request::~Request() {
  if (sink_) {
    auto sink = std::move(sink_);
    sink->error(EIO);
  }
}

Request::Request(Request&&) noexcept = default;

Request& Request::operator=(Request&& other) noexcept {
  if (this == &other) return *this;
  if (sink_) {
    auto sink = std::move(sink_);
    sink->error(EIO);
  }
  id_ = other.id_;
  sink_ = std::move(other.sink_);
  return *this;
}

std::uint64_t Request::id() const noexcept { return id_; }
bool Request::pending() const noexcept { return sink_ != nullptr; }

void Request::reply_error(int number) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->error(normalized_error(number));
}

void Request::reply_entry(const Inode& inode) noexcept {
  reply_entry(inode, 0.0, 0.0);
}

void Request::reply_entry(const Inode& inode, double attr_ttl_s,
                          double entry_ttl_s) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->set_cache_ttl(attr_ttl_s, entry_ttl_s);
  sink->entry(inode);
}

void Request::reply_attributes(const Inode& inode) noexcept {
  reply_attributes(inode, 0.0);
}

void Request::reply_attributes(const Inode& inode, double attr_ttl_s) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->set_cache_ttl(attr_ttl_s, 0.0);
  sink->attributes(inode);
}

void Request::reply_open(const OpenReply& reply) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->opened(reply);
}

void Request::reply_create(const Inode& inode,
                           const OpenReply& reply) noexcept {
  reply_create(inode, reply, 0.0, 0.0);
}

void Request::reply_create(const Inode& inode, const OpenReply& reply,
                           double attr_ttl_s, double entry_ttl_s) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->set_cache_ttl(attr_ttl_s, entry_ttl_s);
  sink->created(inode, reply);
}

void Request::reply_data(std::span<const std::byte> bytes) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->data(bytes);
}

void Request::reply_written(std::size_t count) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->written(count);
}

void Request::reply_copied(std::size_t count) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->copied(count);
}

void Request::reply_empty() noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->empty();
}

void Request::reply_directory(const ModelDirectory& value, std::uint64_t offset,
                              std::size_t size) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->directory(value, offset, size);
}

std::size_t Request::reply_directory_page(const ModelDirectoryPage& page,
                                          std::size_t size, bool plus,
                                          double attr_ttl_s,
                                          double entry_ttl_s) noexcept {
  if (!sink_) return 0;
  auto sink = std::move(sink_);
  sink->set_cache_ttl(attr_ttl_s, entry_ttl_s);
  return sink->directory_page(page, size, plus);
}

void Request::reply_statfs(const ModelStatfs& value) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->statfs(value);
}

void Request::reply_size(std::size_t value) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->size(value);
}

void Request::reply_lock(const ModelLock& value) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->locked(value);
}

void Request::reply_seek(std::uint64_t value) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->seeked(value);
}

struct Dispatcher::Impl {
  struct Handle {
    mutable std::shared_mutex mutex;
    std::uint64_t model_token{};
    std::uint64_t inode{};
    std::uint64_t generation{};
    int flags{};
    bool closing{};
    bool is_shadow{};
  };

  struct DirHandle {
    std::uint64_t inode{};
    std::uint64_t generation{};
    bool is_shadow{};
  };

  struct LeaseInfo {
    bool cache_allowed{true};
    std::optional<std::uint64_t> ttl_ns;
    double attr_ttl_s{0.0};
    double entry_ttl_s{0.0};
  };

  LeaseInfo resolve_lease() const noexcept {
    if (options.capability_auth == nullptr) {
      return LeaseInfo{true, std::nullopt, 0.0, 0.0};
    }
    if (options.capability_token.empty()) {
      return LeaseInfo{false, 0ULL, 0.0, 0.0};
    }
    const auto now_s = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    auto verified = options.capability_auth->verify_capability(
        options.capability_token, now_s, options.authority_scope);
    if (!verified || !verified.value().verified) {
      return LeaseInfo{false, 0ULL, 0.0, 0.0};
    }
    const auto fenced = options.capability_auth->authorize_fenced_action(
        verified.value(), platform::ports::CapabilityOperation::read_metadata,
        options.authority_scope.authority_epoch);
    if (!fenced.ok() || verified.value().grant.expires_at_s <= now_s) {
      return LeaseInfo{false, 0ULL, 0.0, 0.0};
    }
    const std::uint64_t rem_s = verified.value().grant.expires_at_s - now_s;
    std::uint64_t rem_ns = rem_s > (std::numeric_limits<std::uint64_t>::max() /
                                    1000000000ULL)
                               ? std::numeric_limits<std::uint64_t>::max()
                               : rem_s * 1000000000ULL;
    if (options.capability_lease_ttl_ns > 0 &&
        options.capability_lease_ttl_ns < rem_ns) {
      rem_ns = options.capability_lease_ttl_ns;
    }
    const double rem_sec = static_cast<double>(rem_ns) / 1e9;
    const double attr_ttl =
        std::clamp(rem_sec, 0.0, std::max(0.0, options.loop_policy.max_attr_ttl_s));
    const double entry_ttl =
        std::clamp(rem_sec, 0.0, std::max(0.0, options.loop_policy.max_entry_ttl_s));
    return LeaseInfo{true, rem_ns, attr_ttl, entry_ttl};
  }

  Result<Inode> resolve_inode_attr(std::uint64_t inode,
                                   const LeaseInfo& lease) const {
    if (lease.cache_allowed) {
      auto cached = cache->find_latest(inode);
      if (cached) return cached;
    }
    if (model) {
      auto res = model->getattr(inode);
      if (res) return res;
      if (options.metadata_port == nullptr ||
          (res.error().number != ENOENT && res.error().number != EOPNOTSUPP)) {
        return res;
      }
    }
    if (options.metadata_port != nullptr) {
      auto meta_res = options.metadata_port->getattr(inode);
      if (meta_res) return Result<Inode>::success(from_metadata_view(meta_res.value()));
      return Result<Inode>::failure(port_err_to_errno(meta_res.error()));
    }
    return Result<Inode>::failure(ENODEV);
  }

  int authorize_inode(std::uint64_t inode,
                      const platform::cluster::CallerIdentity& caller,
                      platform::cluster::AccessMask mask,
                      const LeaseInfo& lease) const {
    if (options.auth_enforcer == nullptr) return 0;
    auto attr = resolve_inode_attr(inode, lease);
    if (!attr) return attr.error().number;
    const auto st =
        options.auth_enforcer->check_access(caller, to_auth_meta(attr.value()), mask);
    return st.ok() ? 0 : cluster_err_to_errno(st.error());
  }

  void notify_invalidate(std::uint64_t ino, std::uint64_t parent,
                         std::string_view name) {
    InvalidationCallback cb;
    {
      std::lock_guard lock(inval_mutex);
      cb = invalidation_cb;
    }
    if (cb) cb(ino, parent, name);
  }

  std::shared_ptr<Handle> find_handle(std::uint64_t value,
                                      std::uint64_t inode) const {
    std::shared_lock lock(handles_mutex);
    const auto found = handles.find(value);
    if (found == handles.end() || found->second->inode != inode) return {};
    return found->second;
  }

  bool valid_dir_handle(std::uint64_t value, std::uint64_t inode) const {
    if (value == 0) return true;
    std::shared_lock lock(dir_handles_mutex);
    const auto found = dir_handles.find(value);
    return found != dir_handles.end() && found->second.inode == inode;
  }

  Error cache_inode(const Inode& inode, const LeaseInfo& lease,
                    std::optional<std::uint64_t> expected_epoch = std::nullopt,
                    bool is_mutation = false) const {
    if (!lease.cache_allowed) {
      cache->invalidate_inode(inode.number);
      return {};
    }
    const auto err =
        cache->remember(inode, lease.ttl_ns, expected_epoch, is_mutation);
    return err.number == ESTALE ? Error{} : err;
  }

  Error cache_dentry(std::uint64_t parent, std::string_view name,
                     const Inode& inode, const LeaseInfo& lease,
                     std::uint64_t expected_epoch,
                     bool is_mutation = false) const {
    if (!lease.cache_allowed) {
      cache->invalidate_entry(parent, name);
      cache->invalidate_inode(inode.number);
      return {};
    }
    const auto err = cache->remember_dentry(parent, name, inode, lease.ttl_ns,
                                            expected_epoch, is_mutation);
    return err.number == ESTALE ? Error{} : err;
  }

  Result<ModelDirectoryPage> collect_directory_page(
      std::uint64_t inode, std::uint64_t offset, std::size_t max_entries) const {
    std::uint64_t cursor = offset;
    ModelDirectoryPage combined{inode, 0, {}, 0, 0, false};
    bool first_page = true;
    const bool filter_shadow = (options.version_shadow != nullptr);
    while (combined.entries.size() < max_entries) {
      const std::size_t need = max_entries - combined.entries.size();
      auto page = model->directory_page(inode, cursor, need);
      if (!page) return page;
      if (first_page) {
        combined.generation = page.value().generation;
        combined.start_index = page.value().start_index;
        first_page = false;
      }
      for (std::size_t i = 0; i < page.value().entries.size(); ++i) {
        auto& entry = page.value().entries[i];
        if (filter_shadow && options.version_shadow->is_shadow_entry_name(entry.name)) {
          continue;
        }
        if (entry.next_offset == 0) {
          entry.next_offset = encode_page_offset(page.value().generation,
                                                 page.value().start_index + i + 1);
        }
        if (combined.entries.empty()) {
          combined.start_index = page.value().start_index + i;
        }
        combined.entries.push_back(std::move(entry));
      }
      combined.has_more = page.value().has_more;
      combined.next_offset = page.value().next_offset;
      if (!page.value().has_more || page.value().next_offset == 0 ||
          page.value().next_offset == cursor || page.value().entries.empty()) {
        break;
      }
      cursor = page.value().next_offset;
    }
    return Result<ModelDirectoryPage>::success(std::move(combined));
  }

  void write_buf_impl(Request request, std::uint64_t inode,
                      std::uint64_t handle, std::uint64_t offset,
                      std::span<const std::span<const std::byte>> buffers,
                      bool reserve_budget);
  void readdir_impl(Request request, std::uint64_t inode, std::uint64_t offset,
                    std::size_t size, std::uint64_t handle,
                    const platform::cluster::CallerIdentity& caller, bool plus);

  std::shared_ptr<FileModel> model;
  std::shared_ptr<InodeCache> cache;
  DispatcherOptions options;
  mutable std::shared_mutex handles_mutex;
  std::unordered_map<std::uint64_t, std::shared_ptr<Handle>> handles;
  std::uint64_t next_handle{1};
  mutable std::shared_mutex dir_handles_mutex;
  std::unordered_map<std::uint64_t, DirHandle> dir_handles;
  std::uint64_t next_dir_handle{1};
  std::mutex inval_mutex;
  InvalidationCallback invalidation_cb;

  ~Impl() {
    std::vector<std::shared_ptr<Handle>> remaining;
    {
      std::unique_lock lock(handles_mutex);
      for (const auto& [value, handle] : handles) {
        (void)value;
        remaining.push_back(handle);
      }
      handles.clear();
    }
    for (const auto& handle : remaining) {
      std::unique_lock operation(handle->mutex);
      if (!handle->closing) {
        handle->closing = true;
        if (handle->is_shadow && options.version_shadow != nullptr) {
          try {
            (void)options.version_shadow->release(handle->model_token);
          } catch (...) {
          }
        } else if (model) {
          try {
            (void)model->close(handle->model_token);
          } catch (...) {
          }
        }
      }
    }
  }
};

Dispatcher::Dispatcher(std::shared_ptr<FileModel> model,
                       std::shared_ptr<InodeCache> cache,
                       DispatcherOptions options)
    : impl_(std::make_unique<Impl>()) {
  impl_->model = std::move(model);
  impl_->cache = cache ? std::move(cache) : std::make_shared<InodeCache>();
  impl_->options = std::move(options);
}

Dispatcher::~Dispatcher() = default;
Dispatcher::Dispatcher(Dispatcher&&) noexcept = default;
Dispatcher& Dispatcher::operator=(Dispatcher&&) noexcept = default;

void Dispatcher::lookup(Request request, std::uint64_t parent,
                        std::string_view name) {
  lookup(std::move(request), parent, name, default_caller());
}

void Dispatcher::lookup(Request request, std::uint64_t parent,
                        std::string_view name,
                        const platform::cluster::CallerIdentity& caller) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  if (impl_->options.version_shadow != nullptr &&
      (impl_->options.version_shadow->handles_inode(parent) ||
       impl_->options.version_shadow->is_shadow_entry_name(name))) {
    if (!impl_->options.version_shadow->handles_inode(parent) &&
        impl_->options.auth_enforcer != nullptr) {
      const int err = impl_->authorize_inode(
          parent, caller, platform::cluster::AccessMask::execute,
          impl_->resolve_lease());
      if (err != 0) {
        request.reply_error(err);
        return;
      }
    }
    auto sres = impl_->options.version_shadow->lookup(caller, parent, name);
    if (!sres) {
      request.reply_error(cluster_err_to_errno(sres.error()));
      return;
    }
    const Inode sinode = from_shadow_attr(sres.value());
    impl_->cache->record_lookup(sinode.number);
    request.reply_entry(sinode, 0.0, 0.0);
    return;
  }
  const auto lease = impl_->resolve_lease();
  if (impl_->options.auth_enforcer != nullptr) {
    const int err = impl_->authorize_inode(
        parent, caller, platform::cluster::AccessMask::execute, lease);
    if (err != 0) {
      request.reply_error(err);
      return;
    }
  }
  if (lease.cache_allowed) {
    auto cached = impl_->cache->find_entry(parent, name);
    if (cached) {
      impl_->cache->record_lookup(cached.value().number);
      request.reply_entry(cached.value(), lease.attr_ttl_s, lease.entry_ttl_s);
      return;
    }
  } else {
    impl_->cache->invalidate_entry(parent, name);
  }
  const std::uint64_t lookup_epoch = impl_->cache->invalidation_epoch();
  Result<Inode> result = Result<Inode>::failure(ENODEV);
  if (impl_->model) {
    result = impl_->model->lookup(parent, name);
  }
  if (!result && impl_->options.metadata_port != nullptr &&
      (!impl_->model || result.error().number == ENOENT ||
       result.error().number == EOPNOTSUPP)) {
    auto lid = impl_->options.metadata_port->lookup(parent, name);
    if (lid) {
      auto mattr = impl_->options.metadata_port->getattr(lid.value());
      if (mattr) {
        result = Result<Inode>::success(from_metadata_view(mattr.value()));
      } else {
        result = Result<Inode>::failure(port_err_to_errno(mattr.error()));
      }
    } else {
      const int port_err = port_err_to_errno(lid.error());
      if (!impl_->model || result.error().number == EOPNOTSUPP || port_err != ENOENT) {
        result = Result<Inode>::failure(port_err);
      }
    }
  }
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto cache_error = impl_->cache_dentry(
      parent, name, result.value(), lease, lookup_epoch);
  if (cache_error) {
    request.reply_error(cache_error.number);
    return;
  }
  impl_->cache->record_lookup(result.value().number);
  request.reply_entry(result.value(), lease.attr_ttl_s, lease.entry_ttl_s);
}

void Dispatcher::getattr(Request request, std::uint64_t inode) {
  getattr(std::move(request), inode, default_caller());
}

void Dispatcher::getattr(Request request, std::uint64_t inode,
                         const platform::cluster::CallerIdentity& caller) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  if (impl_->options.version_shadow != nullptr &&
      impl_->options.version_shadow->handles_inode(inode)) {
    auto sres = impl_->options.version_shadow->getattr(caller, inode);
    if (!sres) {
      request.reply_error(cluster_err_to_errno(sres.error()));
      return;
    }
    request.reply_attributes(from_shadow_attr(sres.value()), 0.0);
    return;
  }
  const auto lease = impl_->resolve_lease();
  if (lease.cache_allowed) {
    auto cached = impl_->cache->find_latest(inode);
    if (cached) {
      request.reply_attributes(cached.value(), lease.attr_ttl_s);
      return;
    }
  } else {
    impl_->cache->invalidate_inode(inode);
  }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->resolve_inode_attr(inode, {false, 0ULL, 0.0, 0.0});
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto cache_error = impl_->cache_inode(result.value(), lease, epoch);
  if (cache_error) {
    request.reply_error(cache_error.number);
    return;
  }
  request.reply_attributes(result.value(), lease.attr_ttl_s);
}

void Dispatcher::access(Request request, std::uint64_t inode,
                        const platform::cluster::CallerIdentity& caller,
                        int mask) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  if (impl_->options.auth_enforcer == nullptr) {
    request.reply_error(ENOSYS);
    return;
  }
  const auto lease = impl_->resolve_lease();
  auto attr = impl_->resolve_inode_attr(inode, lease);
  if (!attr) {
    request.reply_error(attr.error().number);
    return;
  }
  const auto st = impl_->options.auth_enforcer->check_access(
      caller, to_auth_meta(attr.value()), access_mask_from_posix(mask));
  if (!st.ok()) {
    request.reply_error(cluster_err_to_errno(st.error()));
    return;
  }
  request.reply_empty();
}

void Dispatcher::open(Request request, std::uint64_t inode, int flags) {
  open(std::move(request), inode, flags, default_caller());
}

void Dispatcher::open(Request request, std::uint64_t inode, int flags,
                      const platform::cluster::CallerIdentity& caller) {
  const int flag_error = validate_open_flags(flags);
  if (flag_error != 0) {
    request.reply_error(flag_error);
    return;
  }
  const bool direct_io = (flags & kDirectOpenFlag) != 0;
  if (impl_->options.version_shadow != nullptr &&
      impl_->options.version_shadow->handles_inode(inode)) {
    const int acc = flags & O_ACCMODE;
    const bool write_req = (acc == O_WRONLY || acc == O_RDWR);
    auto sopen = impl_->options.version_shadow->open(caller, inode, write_req);
    if (!sopen) {
      request.reply_error(cluster_err_to_errno(sopen.error()));
      return;
    }
    auto handle = std::make_shared<Impl::Handle>();
    handle->model_token = sopen.value().handle;
    handle->inode = inode;
    handle->generation = 1ULL;
    handle->flags = flags;
    handle->is_shadow = true;
    std::uint64_t value{};
    {
      std::unique_lock lock(impl_->handles_mutex);
      if (impl_->next_handle == 0) {
        (void)impl_->options.version_shadow->release(sopen.value().handle);
        request.reply_error(EOVERFLOW);
        return;
      }
      value = impl_->next_handle++;
      impl_->handles.emplace(value, std::move(handle));
    }
    request.reply_open({value, true, false});
    return;
  }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto attributes = impl_->model->getattr(inode);
  if (!attributes) {
    request.reply_error(attributes.error().number);
    return;
  }
  if (impl_->options.auth_enforcer != nullptr) {
    using M = platform::cluster::AccessMask;
    const int acc = flags & O_ACCMODE;
    M mask = M::none;
    if (acc == O_RDONLY) mask = M::read;
    else if (acc == O_WRONLY) mask = M::write;
    else mask = M::read | M::write;
    const auto st = impl_->options.auth_enforcer->check_access(
        caller, to_auth_meta(attributes.value()), mask);
    if (!st.ok()) {
      request.reply_error(cluster_err_to_errno(st.error()));
      return;
    }
  }
  auto opened = impl_->model->open(inode, attributes.value().generation, flags);
  if (!opened) {
    request.reply_error(opened.error().number);
    return;
  }
  const auto lease = impl_->resolve_lease();
  const auto cache_error = impl_->cache_inode(
      opened.value().inode, lease, epoch, (flags & O_TRUNC) != 0);
  if (cache_error) {
    (void)impl_->model->close(opened.value().token);
    request.reply_error(cache_error.number);
    return;
  }
  auto handle = std::make_shared<Impl::Handle>();
  handle->model_token = opened.value().token;
  handle->inode = inode;
  handle->generation = opened.value().inode.generation;
  handle->flags = flags;
  std::uint64_t value{};
  {
    std::unique_lock lock(impl_->handles_mutex);
    if (impl_->next_handle == 0) {
      (void)impl_->model->close(opened.value().token);
      request.reply_error(EOVERFLOW);
      return;
    }
    value = impl_->next_handle++;
    impl_->handles.emplace(value, std::move(handle));
  }
  request.reply_open({value, direct_io, false});
}

void Dispatcher::create(Request request, std::uint64_t parent,
                        std::string_view name, std::uint32_t mode, int flags,
                        std::uint32_t uid, std::uint32_t gid) {
  create(std::move(request), parent, name, mode, flags,
         platform::cluster::CallerIdentity{uid, gid, {}});
}

void Dispatcher::create(Request request, std::uint64_t parent,
                        std::string_view name, std::uint32_t mode, int flags,
                        const platform::cluster::CallerIdentity& caller) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  const int model_flags = flags & ~(O_CREAT | O_EXCL);
  const int flag_error = validate_open_flags(model_flags);
  if (flag_error != 0) {
    request.reply_error(flag_error);
    return;
  }
  const bool direct_io = (model_flags & kDirectOpenFlag) != 0;
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  std::uint32_t eff_mode = mode;
  std::uint32_t eff_gid = caller.gid;
  const auto lease = impl_->resolve_lease();
  if (impl_->options.auth_enforcer != nullptr) {
    auto pattr = impl_->resolve_inode_attr(parent, lease);
    if (!pattr) {
      request.reply_error(pattr.error().number);
      return;
    }
    const auto pmeta = to_auth_meta(pattr.value());
    const auto access_st = impl_->options.auth_enforcer->check_access(
        caller, pmeta,
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute);
    if (!access_st.ok()) {
      request.reply_error(cluster_err_to_errno(access_st.error()));
      return;
    }
    auto resolved = impl_->options.auth_enforcer->resolve_create_mode_and_gid(
        caller, pmeta, platform::cluster::InodeKind::regular,
        mode & platform::cluster::kModePermMask);
    if (!resolved) {
      request.reply_error(cluster_err_to_errno(resolved.error()));
      return;
    }
    eff_mode = (mode & S_IFMT) != 0 ? ((mode & S_IFMT) | (resolved.value().first & 07777U))
                                    : resolved.value().first;
    eff_gid = resolved.value().second;
  }
  const std::uint64_t create_epoch = impl_->cache->invalidation_epoch();
  auto created =
      impl_->model->create(parent, name, eff_mode, model_flags, caller.uid, eff_gid);
  if (!created) {
    request.reply_error(created.error().number);
    return;
  }
  const auto cache_error = impl_->cache_dentry(
      parent, name, created.value().inode, lease, create_epoch);
  if (cache_error) {
    (void)impl_->model->close(created.value().token);
    request.reply_error(cache_error.number);
    return;
  }
  impl_->cache->record_lookup(created.value().inode.number);
  auto handle = std::make_shared<Impl::Handle>();
  handle->model_token = created.value().token;
  handle->inode = created.value().inode.number;
  handle->generation = created.value().inode.generation;
  handle->flags = model_flags;
  std::uint64_t value{};
  {
    std::unique_lock lock(impl_->handles_mutex);
    if (impl_->next_handle == 0) {
      (void)impl_->model->close(created.value().token);
      request.reply_error(EOVERFLOW);
      return;
    }
    value = impl_->next_handle++;
    impl_->handles.emplace(value, std::move(handle));
  }
  request.reply_create(created.value().inode, {value, direct_io, false},
                       lease.attr_ttl_s, lease.entry_ttl_s);
}

void Dispatcher::read(Request request, std::uint64_t inode,
                      std::uint64_t handle, std::uint64_t offset,
                      std::size_t size) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::read);
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) {
    request.reply_error(EBADF);
    return;
  }
  std::shared_lock operation(opened->mutex);
  if (opened->closing) {
    request.reply_error(EBADF);
    return;
  }
  ScopedBudgetReservation budget(impl_->options.metrics_and_budget,
                                 std::min<std::size_t>(size, 16U * 1024U * 1024U));
  if (budget.error() != 0) {
    request.reply_error(budget.error());
    return;
  }
  if (opened->is_shadow && impl_->options.version_shadow != nullptr) {
    auto sres =
        impl_->options.version_shadow->read(opened->model_token, offset, size);
    if (!sres) {
      request.reply_error(cluster_err_to_errno(sres.error()));
      return;
    }
    lat.add_bytes(sres.value().size());
    request.reply_data(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(sres.value().data()),
                                   sres.value().size()));
    return;
  }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  auto result = impl_->model->read(opened->model_token, offset, size);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  if (result.value().inode.generation != opened->generation) {
    request.reply_error(ESTALE);
    return;
  }
  lat.add_bytes(result.value().bytes.size());
  request.reply_data(result.value().bytes);
}

void Dispatcher::write(Request request, std::uint64_t inode,
                       std::uint64_t handle, std::uint64_t offset,
                       std::span<const std::byte> data) {
  const std::span<const std::byte> single[1]{data};
  write_buf(std::move(request), inode, handle, offset, single);
}

void Dispatcher::Impl::write_buf_impl(
    Request request, std::uint64_t inode, std::uint64_t handle,
    std::uint64_t offset,
    std::span<const std::span<const std::byte>> buffers, bool reserve_budget) {
  ScopedLatencyObserver lat(options.metrics_and_budget,
                            platform::ports::WorkloadKind::write);
  auto opened = find_handle(handle, inode);
  if (!opened) {
    request.reply_error(EBADF);
    return;
  }
  std::size_t total_bytes = 0;
  for (const auto& buf : buffers) total_bytes += buf.size();
  ScopedBudgetReservation budget(
      reserve_budget ? options.metrics_and_budget : nullptr, total_bytes);
  if (budget.error() != 0) {
    request.reply_error(budget.error());
    return;
  }
  std::unique_lock operation(opened->mutex);
  if (opened->closing) {
    request.reply_error(EBADF);
    return;
  }
  if (opened->is_shadow) {
    request.reply_error(EROFS);
    return;
  }
  if (!model) { request.reply_error(ENODEV); return; }
  const auto epoch = cache->invalidation_epoch();
  auto result = model->write_buf(opened->model_token, offset, buffers,
                                 (opened->flags & O_APPEND) != 0,
                                 synchronous(opened->flags));
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  if (result.value().inode.generation != opened->generation) {
    request.reply_error(ESTALE);
    return;
  }
  if (result.value().published) {
    const auto lease = resolve_lease();
    const auto error = cache_inode(result.value().inode, lease, epoch, true);
    if (error) {
      request.reply_error(error.number);
      return;
    }
    notify_invalidate(inode, 0, {});
  }
  lat.add_bytes(result.value().count);
  request.reply_written(result.value().count);
}

void Dispatcher::write_buf(
    Request request, std::uint64_t inode, std::uint64_t handle,
    std::uint64_t offset, std::span<const std::span<const std::byte>> buffers) {
  impl_->write_buf_impl(std::move(request), inode, handle, offset, buffers, true);
}

void Dispatcher::write_buf_prereserved(
    Request request, std::uint64_t inode, std::uint64_t handle,
    std::uint64_t offset, std::span<const std::span<const std::byte>> buffers) {
  impl_->write_buf_impl(std::move(request), inode, handle, offset, buffers, false);
}

void Dispatcher::flush(Request request, std::uint64_t inode,
                       std::uint64_t handle, bool data_only) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::fsync);
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) {
    request.reply_error(EBADF);
    return;
  }
  std::unique_lock operation(opened->mutex);
  if (opened->closing) {
    request.reply_error(EBADF);
    return;
  }
  if (opened->is_shadow) {
    request.reply_empty();
    return;
  }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->flush(opened->model_token, data_only);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto lease = impl_->resolve_lease();
  const auto error = impl_->cache_inode(result.value(), lease, epoch, true);
  if (error) {
    request.reply_error(error.number);
    return;
  }
  request.reply_empty();
}

void Dispatcher::release(Request request, std::uint64_t inode,
                         std::uint64_t handle) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) {
    request.reply_error(EBADF);
    return;
  }
  Result<Inode> result = Result<Inode>::failure(EIO);
  const auto epoch = impl_->cache->invalidation_epoch();
  bool was_shadow = false;
  {
    std::unique_lock operation(opened->mutex);
    if (opened->closing) {
      request.reply_error(EBADF);
      return;
    }
    opened->closing = true;
    was_shadow = opened->is_shadow;
    if (was_shadow && impl_->options.version_shadow != nullptr) {
      const auto st = impl_->options.version_shadow->release(opened->model_token);
      result = st.ok() ? Result<Inode>::success(Inode{inode, opened->generation, 1ULL})
                       : Result<Inode>::failure(cluster_err_to_errno(st.error()));
    } else if (!impl_->model) {
      result = Result<Inode>::failure(ENODEV);
    } else {
      result = impl_->model->close(opened->model_token);
    }
  }
  {
    std::unique_lock lock(impl_->handles_mutex);
    impl_->handles.erase(handle);
  }
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  if (!was_shadow) {
    const auto lease = impl_->resolve_lease();
    const auto error = impl_->cache_inode(result.value(), lease, epoch, true);
    if (error) {
      request.reply_error(error.number);
      return;
    }
  }
  request.reply_empty();
}

void Dispatcher::truncate(Request request, std::uint64_t inode,
                          std::uint64_t size, std::uint64_t handle) {
  std::uint64_t token = 0;
  std::shared_ptr<Impl::Handle> opened;
  std::unique_lock<std::shared_mutex> operation;
  if (handle != 0) {
    opened = impl_->find_handle(handle, inode);
    if (!opened) {
      request.reply_error(EBADF);
      return;
    }
    operation = std::unique_lock<std::shared_mutex>(opened->mutex);
    if (opened->closing) {
      request.reply_error(EBADF);
      return;
    }
    if (opened->is_shadow) {
      request.reply_error(EROFS);
      return;
    }
    token = opened->model_token;
  } else if (impl_->options.version_shadow != nullptr &&
             impl_->options.version_shadow->handles_inode(inode)) {
    request.reply_error(EROFS);
    return;
  }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->truncate(inode, size, token);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto lease = impl_->resolve_lease();
  const auto error = impl_->cache_inode(result.value(), lease, epoch, true);
  if (error) {
    request.reply_error(error.number);
    return;
  }
  impl_->notify_invalidate(inode, 0, {});
  request.reply_attributes(result.value(), lease.attr_ttl_s);
}

void Dispatcher::rename(Request request, std::uint64_t parent,
                        std::string_view name, std::uint64_t new_parent,
                        std::string_view new_name, unsigned flags) {
  rename(std::move(request), parent, name, new_parent, new_name, flags,
         default_caller());
}

void Dispatcher::rename(Request request, std::uint64_t parent,
                        std::string_view name, std::uint64_t new_parent,
                        std::string_view new_name, unsigned flags,
                        const platform::cluster::CallerIdentity& caller) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  std::optional<std::uint64_t> dst_ino_before;
  if (impl_->options.auth_enforcer != nullptr) {
    const auto lease = impl_->resolve_lease();
    auto p1 = impl_->resolve_inode_attr(parent, lease);
    if (!p1) { request.reply_error(p1.error().number); return; }
    auto p2 = impl_->resolve_inode_attr(new_parent, lease);
    if (!p2) { request.reply_error(p2.error().number); return; }
    const auto mask = platform::cluster::AccessMask::write | platform::cluster::AccessMask::execute;
    const auto st1 = impl_->options.auth_enforcer->check_access(caller, to_auth_meta(p1.value()), mask);
    if (!st1.ok()) { request.reply_error(cluster_err_to_errno(st1.error())); return; }
    const auto st2 = impl_->options.auth_enforcer->check_access(caller, to_auth_meta(p2.value()), mask);
    if (!st2.ok()) { request.reply_error(cluster_err_to_errno(st2.error())); return; }
    if (auto src = impl_->model->lookup(parent, name)) {
      const auto st = impl_->options.auth_enforcer->check_sticky_remove(caller, to_auth_meta(p1.value()), to_auth_meta(src.value()));
      if (!st.ok()) { request.reply_error(cluster_err_to_errno(st.error())); return; }
    }
    if (auto dst = impl_->model->lookup(new_parent, new_name)) {
      dst_ino_before = dst.value().number;
      if ((flags & 1U) == 0U) {
        const auto st = impl_->options.auth_enforcer->check_sticky_remove(caller, to_auth_meta(p2.value()), to_auth_meta(dst.value()));
        if (!st.ok()) { request.reply_error(cluster_err_to_errno(st.error())); return; }
      }
    }
  } else if ((flags & 2U) == 0U) {
    if (auto dst = impl_->model->lookup(new_parent, new_name)) dst_ino_before = dst.value().number;
  }
  auto result = impl_->model->rename_tracking(parent, name, new_parent, new_name, flags);
  if (!result) { request.reply_error(result.error().number); return; }
  impl_->cache->invalidate_entry(parent, name);
  impl_->cache->invalidate_entry(new_parent, new_name);
  const auto replaced_ino = result.value().replaced_inode ? result.value().replaced_inode : dst_ino_before;
  if (replaced_ino.has_value()) impl_->cache->invalidate_inode(*replaced_ino);
  if ((flags & 2U) != 0U) impl_->cache->invalidate_inode(result.value().inode.number);
  request.reply_empty();
}

void Dispatcher::unlink(Request request, std::uint64_t parent,
                        std::string_view name) {
  unlink(std::move(request), parent, name, default_caller());
}

void Dispatcher::unlink(Request request, std::uint64_t parent,
                        std::string_view name,
                        const platform::cluster::CallerIdentity& caller) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto lease = impl_->resolve_lease();
  if (impl_->options.auth_enforcer != nullptr) {
    auto pattr = impl_->resolve_inode_attr(parent, lease);
    if (!pattr) { request.reply_error(pattr.error().number); return; }
    const auto pmeta = to_auth_meta(pattr.value());
    const auto ast = impl_->options.auth_enforcer->check_access(
        caller, pmeta,
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute);
    if (!ast.ok()) { request.reply_error(cluster_err_to_errno(ast.error())); return; }
    if (auto target = impl_->model->lookup(parent, name)) {
      const auto sst = impl_->options.auth_enforcer->check_sticky_remove(
          caller, pmeta, to_auth_meta(target.value()));
      if (!sst.ok()) { request.reply_error(cluster_err_to_errno(sst.error())); return; }
    }
  }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->unlink(parent, name);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  if (result.value().links == 0 || !lease.cache_allowed) {
    impl_->cache->invalidate_entry(parent, name);
    impl_->cache->invalidate_inode(result.value().number);
  } else {
    (void)impl_->cache->invalidate_entry_and_remember(
        parent, name, result.value(), lease.ttl_ns, epoch);
  }
  request.reply_empty();
}

void Dispatcher::setattr(Request request, std::uint64_t inode,
                         const ModelSetattr& changes, std::uint64_t handle) {
  setattr(std::move(request), inode, changes, handle, default_caller());
}

void Dispatcher::setattr(Request request, std::uint64_t inode,
                         const ModelSetattr& changes, std::uint64_t handle,
                         const platform::cluster::CallerIdentity& caller) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  std::shared_ptr<Impl::Handle> opened;
  std::uint64_t token{};
  std::unique_lock<std::shared_mutex> operation;
  if (handle != 0) {
    opened = impl_->find_handle(handle, inode);
    if (!opened) { request.reply_error(EBADF); return; }
    operation = std::unique_lock<std::shared_mutex>(opened->mutex);
    if (opened->closing) { request.reply_error(EBADF); return; }
    if (opened->is_shadow) { request.reply_error(EROFS); return; }
    token = opened->model_token;
  } else if (impl_->options.version_shadow != nullptr &&
             impl_->options.version_shadow->handles_inode(inode)) {
    request.reply_error(EROFS);
    return;
  }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  ModelSetattr effective = changes;
  const auto lease = impl_->resolve_lease();
  if (impl_->options.auth_enforcer != nullptr) {
    auto cur = impl_->resolve_inode_attr(inode, lease);
    if (!cur) { request.reply_error(cur.error().number); return; }
    auto meta = to_auth_meta(cur.value());
    if ((changes.fields & ModelSetattr::mode) != 0) {
      std::uint32_t out_mode = changes.values.mode & platform::cluster::kModePermMask;
      const auto st = impl_->options.auth_enforcer->check_chmod(caller, meta, out_mode);
      if (!st.ok()) { request.reply_error(cluster_err_to_errno(st.error())); return; }
      effective.values.mode =
          (changes.values.mode & ~platform::cluster::kModePermMask) | out_mode;
      meta.mode = out_mode;
    }
    if ((changes.fields & (ModelSetattr::uid | ModelSetattr::gid)) != 0) {
      std::optional<std::uint32_t> nuid;
      std::optional<std::uint32_t> ngid;
      if ((changes.fields & ModelSetattr::uid) != 0) nuid = changes.values.uid;
      if ((changes.fields & ModelSetattr::gid) != 0) ngid = changes.values.gid;
      std::uint32_t out_mode = meta.mode;
      const auto st = impl_->options.auth_enforcer->check_chown(
          caller, meta, nuid, ngid, out_mode);
      if (!st.ok()) { request.reply_error(cluster_err_to_errno(st.error())); return; }
      if (out_mode != meta.mode) {
        effective.fields |= ModelSetattr::mode;
        effective.values.mode =
            (cur.value().mode & ~platform::cluster::kModePermMask) | out_mode;
      }
    }
    if ((changes.fields & ModelSetattr::size) != 0 && handle == 0) {
      const auto st = impl_->options.auth_enforcer->check_access(
          caller, meta, platform::cluster::AccessMask::write);
      if (!st.ok()) { request.reply_error(cluster_err_to_errno(st.error())); return; }
    }
    if ((changes.fields & (ModelSetattr::atime | ModelSetattr::mtime)) != 0 &&
        caller.uid != 0U && caller.uid != meta.uid) {
      const auto st = impl_->options.auth_enforcer->check_access(
          caller, meta, platform::cluster::AccessMask::write);
      if (!st.ok()) { request.reply_error(cluster_err_to_errno(st.error())); return; }
    }
  }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->setattr(inode, effective, token);
  if (!result) { request.reply_error(result.error().number); return; }
  (void)impl_->cache_inode(result.value(), lease, epoch, true);
  impl_->notify_invalidate(inode, 0, {});
  request.reply_attributes(result.value(), lease.attr_ttl_s);
}

void Dispatcher::readlink(Request request, std::uint64_t inode) {
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  auto result = impl_->model->readlink(inode);
  if (!result) request.reply_error(result.error().number);
  else request.reply_data(result.value());
}

void Dispatcher::make_node(Request request, std::uint64_t parent,
    std::string_view name, std::uint32_t mode, std::uint64_t device,
    std::span<const std::byte> target, std::uint32_t uid, std::uint32_t gid) {
  make_node(std::move(request), parent, name, mode, device, target,
            platform::cluster::CallerIdentity{uid, gid, {}});
}

void Dispatcher::make_node(Request request, std::uint64_t parent,
    std::string_view name, std::uint32_t mode, std::uint64_t device,
    std::span<const std::byte> target,
    const platform::cluster::CallerIdentity& caller) {
  ScopedLatencyObserver lat(impl_->options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  std::uint32_t eff_mode = mode;
  std::uint32_t eff_gid = caller.gid;
  const auto lease = impl_->resolve_lease();
  if (impl_->options.auth_enforcer != nullptr) {
    auto pattr = impl_->resolve_inode_attr(parent, lease);
    if (!pattr) { request.reply_error(pattr.error().number); return; }
    const auto pmeta = to_auth_meta(pattr.value());
    const auto ast = impl_->options.auth_enforcer->check_access(
        caller, pmeta,
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute);
    if (!ast.ok()) { request.reply_error(cluster_err_to_errno(ast.error())); return; }
    const auto kind = S_ISDIR(mode)
                          ? platform::cluster::InodeKind::directory
                          : (S_ISLNK(mode)
                                 ? platform::cluster::InodeKind::symlink
                                 : platform::cluster::InodeKind::regular);
    auto resolved = impl_->options.auth_enforcer->resolve_create_mode_and_gid(
        caller, pmeta, kind, mode & platform::cluster::kModePermMask);
    if (!resolved) {
      request.reply_error(cluster_err_to_errno(resolved.error()));
      return;
    }
    eff_mode = (mode & S_IFMT) != 0 ? ((mode & S_IFMT) | (resolved.value().first & 07777U))
                                    : resolved.value().first;
    eff_gid = resolved.value().second;
  }
  const std::uint64_t epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->make_node(parent, name, eff_mode, device, target,
                                        caller.uid, eff_gid);
  if (!result) { request.reply_error(result.error().number); return; }
  (void)impl_->cache_dentry(parent, name, result.value(), lease, epoch);
  impl_->cache->record_lookup(result.value().number);
  request.reply_entry(result.value(), lease.attr_ttl_s, lease.entry_ttl_s);
}

void Dispatcher::link(Request request, std::uint64_t inode,
                      std::uint64_t parent, std::string_view name) {
  link(std::move(request), inode, parent, name, default_caller());
}

void Dispatcher::link(Request request, std::uint64_t inode,
                      std::uint64_t parent, std::string_view name,
                      const platform::cluster::CallerIdentity& caller) {
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto lease = impl_->resolve_lease();
  if (impl_->options.auth_enforcer != nullptr) {
    const int err = impl_->authorize_inode(
        parent, caller,
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute,
        lease);
    if (err != 0) { request.reply_error(err); return; }
  }
  const std::uint64_t epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->link(inode, parent, name);
  if (!result) { request.reply_error(result.error().number); return; }
  (void)impl_->cache_dentry(parent, name, result.value(), lease, epoch, true);
  impl_->cache->record_lookup(result.value().number);
  request.reply_entry(result.value(), lease.attr_ttl_s, lease.entry_ttl_s);
}

void Dispatcher::rmdir(Request request, std::uint64_t parent,
                       std::string_view name) {
  rmdir(std::move(request), parent, name, default_caller());
}

void Dispatcher::rmdir(Request request, std::uint64_t parent,
                       std::string_view name,
                       const platform::cluster::CallerIdentity& caller) {
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  if (impl_->options.auth_enforcer != nullptr) {
    const auto lease = impl_->resolve_lease();
    auto pattr = impl_->resolve_inode_attr(parent, lease);
    if (!pattr) { request.reply_error(pattr.error().number); return; }
    const auto pmeta = to_auth_meta(pattr.value());
    const auto ast = impl_->options.auth_enforcer->check_access(
        caller, pmeta,
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute);
    if (!ast.ok()) { request.reply_error(cluster_err_to_errno(ast.error())); return; }
    if (auto target = impl_->model->lookup(parent, name)) {
      const auto sst = impl_->options.auth_enforcer->check_sticky_remove(
          caller, pmeta, to_auth_meta(target.value()));
      if (!sst.ok()) { request.reply_error(cluster_err_to_errno(sst.error())); return; }
    }
  }
  auto result = impl_->model->rmdir(parent, name);
  if (!result) { request.reply_error(result.error().number); return; }
  impl_->cache->invalidate_entry(parent, name);
  impl_->cache->invalidate_inode(result.value().number);
  request.reply_empty();
}

void Dispatcher::opendir(Request request, std::uint64_t inode) {
  opendir(std::move(request), inode, default_caller());
}

void Dispatcher::opendir(Request request, std::uint64_t inode,
                         const platform::cluster::CallerIdentity& caller) {
  const bool is_shadow = impl_->options.version_shadow != nullptr &&
                         impl_->options.version_shadow->handles_inode(inode);
  std::uint64_t gen = 1ULL;
  if (is_shadow) {
    auto sattr = impl_->options.version_shadow->getattr(caller, inode);
    if (!sattr) {
      request.reply_error(cluster_err_to_errno(sattr.error()));
      return;
    }
    if (!S_ISDIR(sattr.value().mode)) {
      request.reply_error(ENOTDIR);
      return;
    }
  } else {
    if (!impl_->model) { request.reply_error(ENODEV); return; }
    const auto lease = impl_->resolve_lease();
    auto attr = impl_->resolve_inode_attr(inode, lease);
    if (!attr) { request.reply_error(attr.error().number); return; }
    if (!S_ISDIR(attr.value().mode)) { request.reply_error(ENOTDIR); return; }
    if (impl_->options.auth_enforcer != nullptr) {
      const auto st = impl_->options.auth_enforcer->check_access(
          caller, to_auth_meta(attr.value()),
          platform::cluster::AccessMask::read);
      if (!st.ok()) { request.reply_error(cluster_err_to_errno(st.error())); return; }
    }
    gen = attr.value().generation;
  }
  std::uint64_t dh{};
  {
    std::unique_lock lock(impl_->dir_handles_mutex);
    if (impl_->next_dir_handle == 0) { request.reply_error(EOVERFLOW); return; }
    dh = impl_->next_dir_handle++;
    impl_->dir_handles.emplace(dh, Impl::DirHandle{inode, gen, is_shadow});
  }
  request.reply_open({dh, false, false});
}

void Dispatcher::releasedir(Request request, std::uint64_t inode,
                            std::uint64_t handle) {
  bool erased = false;
  {
    std::unique_lock lock(impl_->dir_handles_mutex);
    const auto it = impl_->dir_handles.find(handle);
    if (it != impl_->dir_handles.end() && it->second.inode == inode) {
      impl_->dir_handles.erase(it);
      erased = true;
    }
  }
  if (!erased) {
    request.reply_error(EBADF);
    return;
  }
  request.reply_empty();
}

void Dispatcher::Impl::readdir_impl(
    Request request, std::uint64_t inode, std::uint64_t offset,
    std::size_t size, std::uint64_t handle,
    const platform::cluster::CallerIdentity& caller, bool plus) {
  ScopedLatencyObserver lat(options.metrics_and_budget,
                            platform::ports::WorkloadKind::metadata);
  if (!valid_dir_handle(handle, inode)) {
    request.reply_error(EBADF);
    return;
  }
  if (options.version_shadow != nullptr &&
      options.version_shadow->handles_inode(inode)) {
    auto sdir = options.version_shadow->readdir(caller, inode);
    if (!sdir) { request.reply_error(cluster_err_to_errno(sdir.error())); return; }
    if (size == 0) {
      ModelDirectoryPage empty{inode, 1ULL, {}, 0ULL, 0ULL, false};
      (void)request.reply_directory_page(empty, 0, plus, 0.0, 0.0);
      return;
    }
    if (offset != 0 && (offset >> 32U) != encode_page_gen_tag(1ULL)) {
      request.reply_error(ESTALE);
      return;
    }
    const std::size_t begin =
        offset == 0 ? 0U : static_cast<std::size_t>(offset & 0xffffffffULL);
    const std::size_t max_entries =
        std::max<std::size_t>(1U, size / (plus ? 128U : 32U));
    ModelDirectoryPage page{inode, 1ULL, {}, begin, 0ULL, false};
    if (begin < sdir.value().size()) {
      const std::size_t end =
          std::min(sdir.value().size(), begin + max_entries);
      page.entries.reserve(end - begin);
      for (std::size_t i = begin; i < end; ++i) {
        page.entries.push_back(
            {sdir.value()[i].name, from_shadow_attr(sdir.value()[i].attr),
             encode_page_offset(1ULL, i + 1)});
      }
      if (end < sdir.value().size()) {
        page.has_more = true;
        page.next_offset = encode_page_offset(1ULL, end);
      }
    }
    if (plus) {
      for (const auto& entry : page.entries) cache->record_lookup(entry.inode.number);
    }
    const std::size_t added =
        request.reply_directory_page(page, size, plus, 0.0, 0.0);
    if (plus) {
      for (std::size_t i = added; i < page.entries.size(); ++i) {
        (void)cache->forget(page.entries[i].inode.number, 1ULL);
      }
    }
    return;
  }
  if (!model) { request.reply_error(ENODEV); return; }
  const auto lease = plus ? resolve_lease() : LeaseInfo{};
  if (options.auth_enforcer != nullptr) {
    const auto auth_lease = plus ? lease : resolve_lease();
    const int err = authorize_inode(
        inode, caller, platform::cluster::AccessMask::read, auth_lease);
    if (err != 0) { request.reply_error(err); return; }
  }
  if (size == 0) {
    ModelDirectoryPage empty{inode, 0ULL, {}, 0ULL, 0ULL, false};
    (void)request.reply_directory_page(empty, 0, plus, lease.attr_ttl_s,
                                       lease.entry_ttl_s);
    return;
  }
  ScopedBudgetReservation budget(
      options.metrics_and_budget,
      std::min<std::size_t>(size, 1024U * 1024U));
  if (budget.error() != 0) { request.reply_error(budget.error()); return; }
  const std::size_t max_entries =
      std::max<std::size_t>(1U, size / (plus ? 128U : 32U));
  const std::uint64_t epoch = plus ? cache->invalidation_epoch() : 0ULL;
  auto page = collect_directory_page(inode, offset, max_entries);
  if (!page) { request.reply_error(page.error().number); return; }
  if (!plus) {
    (void)request.reply_directory_page(page.value(), size, false, 0.0, 0.0);
    return;
  }
  for (const auto& entry : page.value().entries) {
    (void)cache_dentry(inode, entry.name, entry.inode, lease, epoch);
    cache->record_lookup(entry.inode.number);
  }
  const std::size_t added = request.reply_directory_page(
      page.value(), size, true, lease.attr_ttl_s, lease.entry_ttl_s);
  for (std::size_t i = added; i < page.value().entries.size(); ++i) {
    (void)cache->forget(page.value().entries[i].inode.number, 1ULL);
  }
}

void Dispatcher::readdir(Request request, std::uint64_t inode,
                         std::uint64_t offset, std::size_t size,
                         std::uint64_t handle) {
  readdir(std::move(request), inode, offset, size, handle, default_caller());
}

void Dispatcher::readdir(Request request, std::uint64_t inode,
                         std::uint64_t offset, std::size_t size,
                         std::uint64_t handle,
                         const platform::cluster::CallerIdentity& caller) {
  impl_->readdir_impl(std::move(request), inode, offset, size, handle, caller,
                      false);
}

void Dispatcher::readdirplus(Request request, std::uint64_t inode,
                             std::uint64_t offset, std::size_t size,
                             std::uint64_t handle) {
  readdirplus(std::move(request), inode, offset, size, handle, default_caller());
}

void Dispatcher::readdirplus(Request request, std::uint64_t inode,
                             std::uint64_t offset, std::size_t size,
                             std::uint64_t handle,
                             const platform::cluster::CallerIdentity& caller) {
  impl_->readdir_impl(std::move(request), inode, offset, size, handle, caller,
                      true);
}

void Dispatcher::setxattr(Request request, std::uint64_t inode,
                          std::string_view name, std::span<const std::byte> value,
                          int flags) {
  setxattr(std::move(request), inode, name, value, flags, default_caller());
}

void Dispatcher::setxattr(Request request, std::uint64_t inode,
                          std::string_view name, std::span<const std::byte> value,
                          int flags,
                          const platform::cluster::CallerIdentity& caller) {
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto lease = impl_->resolve_lease();
  if (impl_->options.auth_enforcer != nullptr) {
    auto attr = impl_->resolve_inode_attr(inode, lease);
    if (!attr) { request.reply_error(attr.error().number); return; }
    const auto st = impl_->options.auth_enforcer->check_xattr_set(
        caller, to_auth_meta(attr.value()), name, value.size(), 0U, 0U, 0U,
        false);
    if (!st.ok()) { request.reply_error(cluster_err_to_errno(st.error())); return; }
  }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->setxattr(inode, name, value, flags);
  if (!result) { request.reply_error(result.error().number); return; }
  (void)impl_->cache_inode(result.value(), lease, epoch, true);
  impl_->notify_invalidate(inode, 0, {});
  request.reply_empty();
}

void Dispatcher::getxattr(Request request, std::uint64_t inode,
                          std::string_view name, std::size_t size) {
  getxattr(std::move(request), inode, name, size, default_caller());
}

void Dispatcher::getxattr(Request request, std::uint64_t inode,
                          std::string_view name, std::size_t size,
                          const platform::cluster::CallerIdentity& caller) {
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  if (impl_->options.auth_enforcer != nullptr) {
    const int err = impl_->authorize_inode(
        inode, caller, platform::cluster::AccessMask::read,
        impl_->resolve_lease());
    if (err != 0) { request.reply_error(err); return; }
  }
  auto result = impl_->model->getxattr(inode, name);
  if (!result) { request.reply_error(result.error().number); return; }
  if (size == 0) request.reply_size(result.value().size());
  else if (size < result.value().size()) request.reply_error(ERANGE);
  else request.reply_data(result.value());
}

void Dispatcher::listxattr(Request request, std::uint64_t inode, std::size_t size) {
  listxattr(std::move(request), inode, size, default_caller());
}

void Dispatcher::listxattr(Request request, std::uint64_t inode, std::size_t size,
                           const platform::cluster::CallerIdentity& caller) {
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  if (impl_->options.auth_enforcer != nullptr) {
    const int err = impl_->authorize_inode(
        inode, caller, platform::cluster::AccessMask::read,
        impl_->resolve_lease());
    if (err != 0) { request.reply_error(err); return; }
  }
  auto result = impl_->model->listxattr(inode);
  if (!result) { request.reply_error(result.error().number); return; }
  if (size == 0) request.reply_size(result.value().size());
  else if (size < result.value().size()) request.reply_error(ERANGE);
  else request.reply_data(result.value());
}

void Dispatcher::removexattr(Request request, std::uint64_t inode,
                             std::string_view name) {
  removexattr(std::move(request), inode, name, default_caller());
}

void Dispatcher::removexattr(Request request, std::uint64_t inode,
                             std::string_view name,
                             const platform::cluster::CallerIdentity& caller) {
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto lease = impl_->resolve_lease();
  if (impl_->options.auth_enforcer != nullptr) {
    const int err = impl_->authorize_inode(
        inode, caller, platform::cluster::AccessMask::write, lease);
    if (err != 0) { request.reply_error(err); return; }
  }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->removexattr(inode, name);
  if (!result) { request.reply_error(result.error().number); return; }
  (void)impl_->cache_inode(result.value(), lease, epoch, true);
  impl_->notify_invalidate(inode, 0, {});
  request.reply_empty();
}

void Dispatcher::statfs(Request request) {
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  auto result = impl_->model->statfs();
  if (!result) request.reply_error(result.error().number);
  else request.reply_statfs(result.value());
}

void Dispatcher::fallocate(Request request, std::uint64_t inode,
    std::uint64_t handle, int mode, std::uint64_t offset, std::uint64_t length) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) { request.reply_error(EBADF); return; }
  std::unique_lock operation(opened->mutex);
  if (opened->closing) { request.reply_error(EBADF); return; }
  if (opened->is_shadow) { request.reply_error(EROFS); return; }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto epoch = impl_->cache->invalidation_epoch();
  auto result = impl_->model->fallocate(opened->model_token, mode, offset, length);
  if (!result) { request.reply_error(result.error().number); return; }
  const auto lease = impl_->resolve_lease();
  (void)impl_->cache_inode(result.value(), lease, epoch, true);
  impl_->notify_invalidate(inode, 0, {});
  request.reply_empty();
}

void Dispatcher::seek(Request request, std::uint64_t inode, std::uint64_t handle,
                      std::uint64_t offset, int whence) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) { request.reply_error(EBADF); return; }
  std::shared_lock operation(opened->mutex);
  if (opened->closing) { request.reply_error(EBADF); return; }
  if (opened->is_shadow) { request.reply_error(EOPNOTSUPP); return; }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  auto result = impl_->model->seek(opened->model_token, offset, whence);
  if (!result) request.reply_error(result.error().number);
  else request.reply_seek(result.value());
}

void Dispatcher::get_lock(Request request, std::uint64_t inode,
                          std::uint64_t handle, const ModelLock& lock) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) { request.reply_error(EBADF); return; }
  std::shared_lock operation(opened->mutex);
  if (opened->closing) { request.reply_error(EBADF); return; }
  if (opened->is_shadow) { request.reply_error(EOPNOTSUPP); return; }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  auto result = impl_->model->get_lock(opened->model_token, lock);
  if (!result) request.reply_error(result.error().number);
  else request.reply_lock(result.value());
}

void Dispatcher::set_lock(Request request, std::uint64_t inode,
                          std::uint64_t handle, const ModelLock& lock, bool wait) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) { request.reply_error(EBADF); return; }
  std::unique_lock operation(opened->mutex);
  if (opened->closing) { request.reply_error(EBADF); return; }
  if (opened->is_shadow) { request.reply_error(EOPNOTSUPP); return; }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto error = impl_->model->set_lock(opened->model_token, lock, wait);
  if (error) request.reply_error(error.number);
  else request.reply_empty();
}

void Dispatcher::forget(std::uint64_t inode, std::uint64_t nlookup) noexcept {
  try {
    if (impl_->cache->forget(inode, nlookup) == 0 && impl_->model) {
      impl_->model->forget(inode, nlookup);
    }
  } catch (...) {
  }
}

void Dispatcher::forget_multi(std::span<const ForgetEntry> entries) noexcept {
  for (const auto& entry : entries) {
    forget(entry.inode, entry.nlookup);
  }
}

void Dispatcher::ficlone(Request request, std::uint64_t src_inode,
                         std::uint64_t dst_inode,
                         const platform::cluster::CallerIdentity& caller) {
  if (impl_->options.version_shadow != nullptr) {
    const auto st =
        impl_->options.version_shadow->ficlone(caller, src_inode, dst_inode);
    if (st.ok()) {
      impl_->cache->invalidate_inode(dst_inode);
      impl_->notify_invalidate(dst_inode, 0, {});
      request.reply_empty();
      return;
    }
    const int err = cluster_err_to_errno(st.error());
    if (err != EOPNOTSUPP || !impl_->model) {
      request.reply_error(err);
      return;
    }
  }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  const auto err = impl_->model->ficlone(src_inode, dst_inode);
  if (err) request.reply_error(err.number);
  else {
    impl_->cache->invalidate_inode(dst_inode);
    request.reply_empty();
  }
}

void Dispatcher::copy_file_range(
    Request request, const CopyFileRangeParams& params,
    const platform::cluster::CallerIdentity& caller) {
  if (impl_->options.version_shadow != nullptr) {
    const platform::cluster::CopyFileRangeRequest req{
        params.src_inode, params.src_offset, params.dst_inode,
        params.dst_offset, params.length,    params.flags};
    auto sres = impl_->options.version_shadow->copy_file_range(caller, req);
    if (sres) {
      impl_->cache->invalidate_inode(params.dst_inode);
      impl_->notify_invalidate(params.dst_inode, 0, {});
      request.reply_copied(sres.value());
      return;
    }
    const int err = cluster_err_to_errno(sres.error());
    if (err != EOPNOTSUPP || !impl_->model) {
      request.reply_error(err);
      return;
    }
  }
  if (!impl_->model) { request.reply_error(ENODEV); return; }
  auto res = impl_->model->copy_file_range(params);
  if (!res) request.reply_error(res.error().number);
  else {
    impl_->cache->invalidate_inode(params.dst_inode);
    request.reply_copied(res.value());
  }
}

void Dispatcher::set_invalidation_callback(InvalidationCallback cb) {
  std::lock_guard lock(impl_->inval_mutex);
  impl_->invalidation_cb = std::move(cb);
}

MountLoopPolicy Dispatcher::loop_policy() const noexcept {
  return impl_->options.loop_policy;
}

platform::ports::MetricsAndBudgetPort*
Dispatcher::metrics_and_budget() const noexcept {
  return impl_->options.metrics_and_budget;
}

bool Dispatcher::has_posix_auth() const noexcept {
  return impl_->options.auth_enforcer != nullptr;
}

std::pair<double, double> Dispatcher::current_cache_ttls() const noexcept {
  const auto lease = impl_->resolve_lease();
  return {lease.attr_ttl_s, lease.entry_ttl_s};
}

std::shared_ptr<InodeCache> Dispatcher::cache() const noexcept {
  return impl_->cache;
}

std::size_t Dispatcher::open_handles() const noexcept {
  std::shared_lock lock(impl_->handles_mutex);
  return impl_->handles.size();
}

std::string_view describe_open_error(int number) noexcept {
  switch (number) {
    case EINVAL:
      return "invalid access mode or O_TRUNC without write access";
    case ENOTDIR:
      return "O_DIRECTORY requested for a regular inode";
    case EOPNOTSUPP:
      return "creation, path-only, temporary, or unknown open flag";
    case EWOULDBLOCK:
      return "nonblocking writer conflicts with the exclusive writer";
    case EBUSY:
      return "exclusive writer is already open";
    default:
      return "model or filesystem error";
  }
}

}  // namespace harnessfs::client::core
