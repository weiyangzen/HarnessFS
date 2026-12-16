#include "passthrough.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>
#include <utility>

#ifdef __linux__
#include <linux/fuse.h>
#include <sys/ioctl.h>
#if __has_include(<fuse3/fuse_lowlevel.h>)
#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 312
#endif
#include <fuse3/fuse_lowlevel.h>
#define HFS_PASSTHROUGH_HAS_LIBFUSE3 1
#else
#define HFS_PASSTHROUGH_HAS_LIBFUSE3 0
#endif
#ifndef FUSE_DEV_IOC_MAGIC
#define FUSE_DEV_IOC_MAGIC 229
#endif
#ifndef FUSE_DEV_IOC_BACKING_OPEN
struct hfs_fuse_backing_map {
  std::int32_t fd;
  std::uint32_t flags;
  std::uint64_t padding;
};
static_assert(sizeof(hfs_fuse_backing_map) == 16, "fuse_backing_map ABI size must be 16 bytes");
#define HFS_FUSE_DEV_IOC_BACKING_OPEN _IOW(FUSE_DEV_IOC_MAGIC, 1, hfs_fuse_backing_map)
#else
using hfs_fuse_backing_map = fuse_backing_map;
#define HFS_FUSE_DEV_IOC_BACKING_OPEN FUSE_DEV_IOC_BACKING_OPEN
#endif
#ifndef FUSE_DEV_IOC_BACKING_CLOSE
#define HFS_FUSE_DEV_IOC_BACKING_CLOSE _IOW(FUSE_DEV_IOC_MAGIC, 2, std::uint32_t)
#else
#define HFS_FUSE_DEV_IOC_BACKING_CLOSE FUSE_DEV_IOC_BACKING_CLOSE
#endif
#endif  // __linux__

namespace harnessfs::client::passthrough {
namespace {

constexpr KernelVersion kMinPassthroughKernel{6, 9, 0};
constexpr LibfuseVersion kMinPassthroughLibfuse{3, 17, 0};
constexpr std::size_t kStoreEntryBudgetBytes = 128U;
constexpr std::size_t kLeaseBudgetBytes = 64U;
constexpr std::size_t kVerifyChunkBytes = 65536U;

bool valid_key(GenerationKey k) noexcept {
  return k.inode != 0 && k.generation != 0 && k.data_generation != 0;
}

struct KeyLess {
  bool operator()(GenerationKey l, GenerationKey r) const noexcept {
    return std::tuple{l.inode, l.generation, l.data_generation} <
           std::tuple{r.inode, r.generation, r.data_generation};
  }
};

struct LeaseKey {
  GenerationKey key{};
  std::uint64_t ticket{};
};

struct LeaseKeyLess {
  bool operator()(const LeaseKey& l, const LeaseKey& r) const noexcept {
    return std::tuple{l.key.inode, l.key.generation, l.key.data_generation, l.ticket} <
           std::tuple{r.key.inode, r.key.generation, r.key.data_generation, r.ticket};
  }
};

bool newer_or_equal(GenerationKey l, GenerationKey r) noexcept {
  return l.inode == r.inode &&
         (l.generation > r.generation ||
          (l.generation == r.generation && l.data_generation >= r.data_generation));
}

bool strictly_older(GenerationKey l, GenerationKey r) noexcept {
  return l.inode == r.inode &&
         (l.generation < r.generation ||
          (l.generation == r.generation && l.data_generation < r.data_generation));
}

int port_err_to_errno(const platform::ports::PortError& err) noexcept {
  if (err.code == platform::ports::PortErrc::overloaded) return EAGAIN;
  const int mapped = platform::ports::to_errno(err.code);
  return mapped != 0 ? mapped : EIO;
}

std::pair<std::int64_t, std::int64_t> extract_mtime(const struct stat& st) noexcept {
#if (defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
     defined(__OpenBSD__) || defined(__DragonFly__)) && \
    (!defined(_POSIX_C_SOURCE) || defined(_DARWIN_C_SOURCE))
  return {static_cast<std::int64_t>(st.st_mtimespec.tv_sec),
          static_cast<std::int64_t>(st.st_mtimespec.tv_nsec)};
#else
  return {static_cast<std::int64_t>(st.st_mtim.tv_sec),
          static_cast<std::int64_t>(st.st_mtim.tv_nsec)};
#endif
}

class ScopedBudgetReserve final {
 public:
  ScopedBudgetReserve(platform::ports::MetricsAndBudgetPort* port, std::size_t bytes) noexcept
      : port_(port), bytes_(bytes) {
    if (port_ != nullptr && bytes_ > 0) {
      if (const auto st = port_->memory_budget().try_reserve_bytes(bytes_); !st.ok()) {
        err_ = port_err_to_errno(st.error());
        port_ = nullptr;
        bytes_ = 0;
      }
    }
  }
  ~ScopedBudgetReserve() {
    if (port_ != nullptr && bytes_ > 0) port_->memory_budget().release_bytes(bytes_);
  }
  ScopedBudgetReserve(const ScopedBudgetReserve&) = delete;
  ScopedBudgetReserve& operator=(const ScopedBudgetReserve&) = delete;
  [[nodiscard]] int error() const noexcept { return err_; }

 private:
  platform::ports::MetricsAndBudgetPort* port_{nullptr};
  std::size_t bytes_{0};
  int err_{0};
};

void observe_read_metric(platform::ports::MetricsAndBudgetPort* port,
                         std::chrono::steady_clock::time_point start,
                         std::uint64_t logical_bytes, std::uint64_t physical_bytes) noexcept {
  if (port == nullptr) return;
  const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                           std::chrono::steady_clock::now() - start).count();
  (void)port->metrics().observe_workload(
      platform::ports::WorkloadKind::read,
      elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 1ULL,
      logical_bytes, physical_bytes);
}

template <typename Version>
std::optional<Version> parse_version(std::string_view value) noexcept {
  std::array<std::uint32_t, 3> fields{};
  std::size_t field = 0, index = 0;
  while (field < fields.size() && index < value.size()) {
    if (value[index] < '0' || value[index] > '9') break;
    std::uint64_t number = 0;
    while (index < value.size() && value[index] >= '0' && value[index] <= '9') {
      number = number * 10U + static_cast<unsigned>(value[index++] - '0');
      if (number > 0xffffffffU) return std::nullopt;
    }
    fields[field++] = static_cast<std::uint32_t>(number);
    if (field == fields.size()) break;
    if (index >= value.size() || value[index] != '.') break;
    ++index;
  }
  return field == fields.size() ? std::optional<Version>(Version{fields[0], fields[1], fields[2]})
                                : std::nullopt;
}

#ifdef __linux__
std::string read_linux_release() {
  std::ifstream input("/proc/sys/kernel/osrelease");
  std::string value;
  std::getline(input, value);
  return value;
}

bool probe_linux_cap_sys_admin() noexcept {
  std::ifstream status("/proc/self/status");
  std::string line;
  while (std::getline(status, line)) {
    if (line.rfind("CapEff:", 0) == 0) {
      std::string_view sv(line);
      sv.remove_prefix(7);
      while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
      if (sv.empty()) return false;
      std::uint64_t cap_eff = 0;
      for (char c : sv) {
        if (c >= '0' && c <= '9') cap_eff = (cap_eff << 4U) | static_cast<std::uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') cap_eff = (cap_eff << 4U) | static_cast<std::uint64_t>(10 + c - 'a');
        else if (c >= 'A' && c <= 'F') cap_eff = (cap_eff << 4U) | static_cast<std::uint64_t>(10 + c - 'A');
        else break;
      }
      return (cap_eff & (1ULL << 21U)) != 0;
    }
  }
  return false;
}

LibfuseVersion probe_linux_libfuse_version() noexcept {
#if HFS_PASSTHROUGH_HAS_LIBFUSE3
  if (const char* pkg = ::fuse_pkgversion(); pkg != nullptr) {
    if (auto parsed = parse_libfuse_version(pkg)) return *parsed;
  }
  if (const int enc = ::fuse_version(); enc >= 300) {
    return {static_cast<std::uint32_t>(enc / 100), static_cast<std::uint32_t>(enc % 100), 0};
  }
#endif
  return {};
}

bool probe_linux_fuse_device() noexcept {
  const int fd = ::open("/dev/fuse", O_RDWR | O_CLOEXEC);
  if (fd < 0) return false;
  (void)::close(fd);
  return true;
}

std::pair<bool, int> probe_linux_backing_ioctl() noexcept {
  const int dev_fd = ::open("/dev/fuse", O_RDWR | O_CLOEXEC);
  if (dev_fd < 0) return {false, errno};
  hfs_fuse_backing_map map{-1, 0, 0};
  const int rc = ::ioctl(dev_fd, HFS_FUSE_DEV_IOC_BACKING_OPEN, &map);
  const int err = rc < 0 ? errno : 0;
  if (rc >= 0) {
    auto id = static_cast<std::uint32_t>(rc);
    (void)::ioctl(dev_fd, HFS_FUSE_DEV_IOC_BACKING_CLOSE, &id);
    (void)::close(dev_fd);
    return {true, 0};
  }
  (void)::close(dev_fd);
  return (err == EBADF || err == EINVAL) ? std::pair{true, 0} : std::pair{false, err};
}
#endif  // __linux__

}  // namespace

BackingFd::~BackingFd() { if (fd_ >= 0) (void)::close(fd_); }
BackingFd::BackingFd(BackingFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
BackingFd& BackingFd::operator=(BackingFd&& other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) (void)::close(fd_);
    fd_ = other.fd_;
    other.fd_ = -1;
  }
  return *this;
}

bool BackingFile::valid() const noexcept {
  return fd != nullptr && fd->valid() && backing_inode != 0;
}

core::Error BackingFile::verify_unchanged() const noexcept {
  if (!valid()) return {EBADF};
  struct stat st {};
  if (::fstat(fd->fd(), &st) < 0) return {errno};
  if (!S_ISREG(st.st_mode) || st.st_size < 0) return {ESTALE};
  const auto [msec, mnsec] = extract_mtime(st);
  if (static_cast<std::uint64_t>(st.st_size) != size_bytes ||
      static_cast<std::uint64_t>(st.st_dev) != device_id ||
      static_cast<std::uint64_t>(st.st_ino) != backing_inode ||
      msec != mtime_sec || mnsec != mtime_nsec) {
    return {ESTALE};
  }
  return {};
}

bool operator==(const BackingFile& l, const BackingFile& r) noexcept {
  return l.size_bytes == r.size_bytes && l.device_id == r.device_id &&
         l.backing_inode == r.backing_inode && l.mtime_sec == r.mtime_sec &&
         l.mtime_nsec == r.mtime_nsec && l.verified_digest == r.verified_digest &&
         l.path == r.path;
}

bool ImmutableGeneration::eligible() const noexcept {
  return valid_key(key) && complete && immutable &&
         materialization == Materialization::local_nvme && backing.valid();
}

std::optional<KernelVersion> parse_kernel_version(std::string_view release) noexcept {
  return parse_version<KernelVersion>(release);
}
std::optional<LibfuseVersion> parse_libfuse_version(std::string_view version) noexcept {
  return parse_version<LibfuseVersion>(version);
}

bool PassthroughCapabilities::eligible() const noexcept {
  return is_linux && kernel >= kMinPassthroughKernel &&
         libfuse >= kMinPassthroughLibfuse && fuse_device && cap_sys_admin &&
         config_fuse_passthrough && backing_ioctl_supported;
}

PassthroughCapabilities probe_passthrough_capabilities(
    const PassthroughCapabilityOverrides& overrides) {
  PassthroughCapabilities caps{};
#ifdef __linux__
  caps.is_linux = true;
  if (const auto parsed = parse_kernel_version(read_linux_release())) caps.kernel = *parsed;
  caps.libfuse = probe_linux_libfuse_version();
  caps.fuse_device = probe_linux_fuse_device();
  caps.cap_sys_admin = probe_linux_cap_sys_admin();
  const auto [ioctl_ok, ioctl_err] = probe_linux_backing_ioctl();
  caps.config_fuse_passthrough = ioctl_ok;
  caps.backing_ioctl_supported = ioctl_ok;
  caps.probe_errno = ioctl_err;
#else
  caps.is_linux = false;
  caps.probe_errno = ENOSYS;
#endif
  if (overrides.is_linux) caps.is_linux = *overrides.is_linux;
  if (overrides.kernel) caps.kernel = *overrides.kernel;
  if (overrides.libfuse) caps.libfuse = *overrides.libfuse;
  if (overrides.fuse_device) caps.fuse_device = *overrides.fuse_device;
  if (overrides.cap_sys_admin) caps.cap_sys_admin = *overrides.cap_sys_admin;
  if (overrides.config_fuse_passthrough) caps.config_fuse_passthrough = *overrides.config_fuse_passthrough;
  if (overrides.backing_ioctl_supported) {
    caps.backing_ioctl_supported = *overrides.backing_ioctl_supported;
    if (!overrides.config_fuse_passthrough) caps.config_fuse_passthrough = *overrides.backing_ioctl_supported;
  }
  if (overrides.probe_errno) caps.probe_errno = *overrides.probe_errno;
  return caps;
}

PassthroughSelection select_passthrough_mode(
    const PassthroughCapabilities& capabilities, bool requested) {
  if (!requested) return {false, PassthroughFailure::disabled, "passthrough=off:disabled"};
  if (!capabilities.is_linux) return {false, PassthroughFailure::non_linux, "passthrough=off:non_linux"};
  if (capabilities.kernel < kMinPassthroughKernel) {
    return {false, PassthroughFailure::kernel_too_old, "passthrough=off:kernel<6.9"};
  }
  if (capabilities.libfuse < kMinPassthroughLibfuse) {
    return {false, PassthroughFailure::libfuse_too_old, "passthrough=off:libfuse<3.17"};
  }
  if (!capabilities.fuse_device) {
    return {false, PassthroughFailure::no_fuse_device, "passthrough=off:no_fuse_device"};
  }
  if (!capabilities.cap_sys_admin) {
    return {false, PassthroughFailure::no_cap_sys_admin, "passthrough=off:no_cap_sys_admin"};
  }
  if (!capabilities.config_fuse_passthrough) {
    if (capabilities.probe_errno == EPERM || capabilities.probe_errno == EACCES) {
      return {false, PassthroughFailure::ioctl_eperm, "passthrough=off:eperm"};
    }
    return {false, PassthroughFailure::no_config_fuse_passthrough,
            "passthrough=off:no_config_fuse_passthrough"};
  }
  if (!capabilities.backing_ioctl_supported) {
    if (capabilities.probe_errno == EPERM || capabilities.probe_errno == EACCES) {
      return {false, PassthroughFailure::ioctl_eperm, "passthrough=off:eperm"};
    }
    return {false, PassthroughFailure::ioctl_enosys, "passthrough=off:enosys"};
  }
  return {true, PassthroughFailure::none, "passthrough=on"};
}

core::Result<std::uint32_t> open_kernel_backing(int fuse_dev_fd, int backing_fd) noexcept {
  if (fuse_dev_fd < 0 || backing_fd < 0) return core::Result<std::uint32_t>::failure(EINVAL);
#ifdef __linux__
  hfs_fuse_backing_map map{backing_fd, 0, 0};
  const int rc = ::ioctl(fuse_dev_fd, HFS_FUSE_DEV_IOC_BACKING_OPEN, &map);
  if (rc < 0) return core::Result<std::uint32_t>::failure(errno);
  if (rc == 0) return core::Result<std::uint32_t>::failure(EIO);
  return core::Result<std::uint32_t>::success(static_cast<std::uint32_t>(rc));
#else
  (void)fuse_dev_fd;
  (void)backing_fd;
  return core::Result<std::uint32_t>::failure(ENOSYS);
#endif
}

core::Error close_kernel_backing(int fuse_dev_fd, std::uint32_t backing_id) noexcept {
  if (fuse_dev_fd < 0 || backing_id == 0) return {};
#ifdef __linux__
  std::uint32_t id = backing_id;
  return ::ioctl(fuse_dev_fd, HFS_FUSE_DEV_IOC_BACKING_CLOSE, &id) < 0 ? core::Error{errno} : core::Error{};
#else
  (void)fuse_dev_fd;
  (void)backing_id;
  return {ENOSYS};
#endif
}

core::Result<std::uint32_t> open_libfuse_passthrough(void* fuse_req, int backing_fd) noexcept {
  if (fuse_req == nullptr || backing_fd < 0) return core::Result<std::uint32_t>::failure(EINVAL);
#if defined(__linux__) && HFS_PASSTHROUGH_HAS_LIBFUSE3
#if defined(FUSE_VERSION) && defined(FUSE_MAKE_VERSION)
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
  const int id = ::fuse_passthrough_open(static_cast<fuse_req_t>(fuse_req), backing_fd);
  if (id <= 0) return core::Result<std::uint32_t>::failure(errno != 0 ? errno : ENOSYS);
  return core::Result<std::uint32_t>::success(static_cast<std::uint32_t>(id));
#endif
#endif
#endif
  (void)fuse_req;
  (void)backing_fd;
  return core::Result<std::uint32_t>::failure(ENOSYS);
}

core::Error close_libfuse_passthrough(void* fuse_req, std::uint32_t backing_id) noexcept {
  if (fuse_req == nullptr || backing_id == 0) return {};
#if defined(__linux__) && HFS_PASSTHROUGH_HAS_LIBFUSE3
#if defined(FUSE_VERSION) && defined(FUSE_MAKE_VERSION)
#if FUSE_VERSION >= FUSE_MAKE_VERSION(3, 17)
  if (::fuse_passthrough_close(static_cast<fuse_req_t>(fuse_req), static_cast<int>(backing_id)) < 0) {
    return {errno != 0 ? errno : EIO};
  }
  return {};
#endif
#endif
#endif
  (void)fuse_req;
  (void)backing_id;
  return {ENOSYS};
}

struct GenerationStore::Impl {
  struct StoredEntry {
    BackingFile backing;
    std::optional<std::pair<int, std::uint32_t>> kernel_backing;
    std::size_t budget_reserved{};
  };

  Impl(platform::ports::MetricsAndBudgetPort* port, BackingIoctlOps ops)
      : metrics_and_budget(port), ioctl_ops(std::move(ops)) {
    if (!ioctl_ops.open_backing) ioctl_ops.open_backing = &open_kernel_backing;
    if (!ioctl_ops.close_backing) ioctl_ops.close_backing = &close_kernel_backing;
  }
  ~Impl() { clear_locked(); }

  void close_entry_resources(StoredEntry& entry) noexcept {
    if (entry.kernel_backing.has_value()) {
      (void)ioctl_ops.close_backing(entry.kernel_backing->first, entry.kernel_backing->second);
      entry.kernel_backing.reset();
      if (active_backings > 0) --active_backings;
    }
    if (metrics_and_budget != nullptr && entry.budget_reserved > 0) {
      metrics_and_budget->memory_budget().release_bytes(entry.budget_reserved);
      entry.budget_reserved = 0;
    }
  }

  void clear_locked() noexcept {
    for (auto& [k, entry] : entries) {
      (void)k;
      close_entry_resources(entry);
    }
    entries.clear();
    active_backings = 0;
  }

  mutable std::mutex mutex;
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  BackingIoctlOps ioctl_ops;
  std::map<GenerationKey, StoredEntry, KeyLess> entries;
  std::map<std::uint64_t, GenerationKey> newest;
  std::size_t active_backings{};
};

GenerationStore::GenerationStore(platform::ports::MetricsAndBudgetPort* mb, BackingIoctlOps ops)
    : impl_(std::make_unique<Impl>(mb, std::move(ops))) {}
GenerationStore::~GenerationStore() = default;
GenerationStore::GenerationStore(GenerationStore&&) noexcept = default;
GenerationStore& GenerationStore::operator=(GenerationStore&&) noexcept = default;

core::Error GenerationStore::publish(ImmutableGeneration generation) {
  if (!generation.eligible()) return {EINVAL};
  if (const core::Error err = generation.backing.verify_unchanged()) return err;
  std::lock_guard lock(impl_->mutex);
  const auto latest = impl_->newest.find(generation.key.inode);
  if (latest != impl_->newest.end() && !newer_or_equal(generation.key, latest->second)) return {ESTALE};
  if (const auto found = impl_->entries.find(generation.key); found != impl_->entries.end()) {
    return found->second.backing == generation.backing ? core::Error{} : core::Error{EEXIST};
  }
  std::size_t reserved = 0;
  if (impl_->metrics_and_budget != nullptr) {
    const auto st = impl_->metrics_and_budget->memory_budget().try_reserve_bytes(kStoreEntryBudgetBytes);
    if (!st.ok()) return {port_err_to_errno(st.error())};
    reserved = kStoreEntryBudgetBytes;
  }
  impl_->entries.emplace(generation.key, Impl::StoredEntry{std::move(generation.backing), std::nullopt, reserved});
  if (latest == impl_->newest.end() || newer_or_equal(generation.key, latest->second)) {
    impl_->newest.insert_or_assign(generation.key.inode, generation.key);
  }
  return {};
}

core::Result<ImmutableGeneration> GenerationStore::find(GenerationKey key) const {
  if (!valid_key(key)) return core::Result<ImmutableGeneration>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->entries.find(key);
  if (found == impl_->entries.end()) return core::Result<ImmutableGeneration>::failure(ENOENT);
  return core::Result<ImmutableGeneration>::success(
      {key, found->second.backing, true, true, Materialization::local_nvme});
}

core::Result<core::Bytes> GenerationStore::read(GenerationKey key, std::uint64_t offset, std::size_t size) const {
  if (!valid_key(key)) return core::Result<core::Bytes>::failure(EINVAL);
  const auto start = std::chrono::steady_clock::now();
  BackingFile backing;
  platform::ports::MetricsAndBudgetPort* port = nullptr;
  {
    std::lock_guard lock(impl_->mutex);
    const auto found = impl_->entries.find(key);
    if (found == impl_->entries.end()) return core::Result<core::Bytes>::failure(ESTALE);
    backing = found->second.backing;
    port = impl_->metrics_and_budget;
  }
  if (const core::Error err = backing.verify_unchanged()) return core::Result<core::Bytes>::failure(err.number);
  if (offset >= backing.size_bytes || size == 0) {
    observe_read_metric(port, start, 0, 0);
    return core::Result<core::Bytes>::success({});
  }
  if (offset > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
    return core::Result<core::Bytes>::failure(EINVAL);
  }
  const std::size_t want = static_cast<std::size_t>(
      std::min<std::uint64_t>(static_cast<std::uint64_t>(size), backing.size_bytes - offset));
  ScopedBudgetReserve read_budget(port, want);
  if (read_budget.error() != 0) return core::Result<core::Bytes>::failure(read_budget.error());
  core::Bytes out(want);
  std::size_t total_read = 0;
  while (total_read < want) {
    const ssize_t n = ::pread(backing.fd->fd(), out.data() + total_read, want - total_read,
                              static_cast<off_t>(offset + total_read));
    if (n < 0) {
      if (errno == EINTR) continue;
      return core::Result<core::Bytes>::failure(errno);
    }
    if (n == 0) break;
    total_read += static_cast<std::size_t>(n);
  }
  if (total_read != want) return core::Result<core::Bytes>::failure(ESTALE);
  observe_read_metric(port, start, total_read, total_read);
  return core::Result<core::Bytes>::success(std::move(out));
}

core::Result<PassthroughOpenOut> GenerationStore::open_passthrough(GenerationKey key, int fuse_dev_fd) {
  if (!valid_key(key)) return core::Result<PassthroughOpenOut>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->entries.find(key);
  if (found == impl_->entries.end()) return core::Result<PassthroughOpenOut>::failure(ESTALE);
  auto& entry = found->second;
  if (const core::Error err = entry.backing.verify_unchanged()) {
    return core::Result<PassthroughOpenOut>::failure(err.number);
  }
  if (entry.kernel_backing.has_value()) {
    return core::Result<PassthroughOpenOut>::success(PassthroughOpenOut{
        entry.backing.backing_inode, entry.kernel_backing->second,
        kFopenPassthrough | kFopenKeepCache, true, false, true, "passthrough=on"});
  }
  if (fuse_dev_fd < 0) {
    return core::Result<PassthroughOpenOut>::success(PassthroughOpenOut{
        0, 0, 0, false, false, false, "passthrough=off:no_fuse_device"});
  }
  auto opened = impl_->ioctl_ops.open_backing(fuse_dev_fd, entry.backing.fd->fd());
  if (!opened) {
    const int err = opened.error().number;
    if (err == ENOSYS || err == ENOTTY || err == EOPNOTSUPP) {
      return core::Result<PassthroughOpenOut>::success(
          PassthroughOpenOut{0, 0, 0, false, false, false, "passthrough=off:enosys"});
    }
    if (err == EPERM || err == EACCES) {
      return core::Result<PassthroughOpenOut>::success(
          PassthroughOpenOut{0, 0, 0, false, false, false, "passthrough=off:eperm"});
    }
    return core::Result<PassthroughOpenOut>::failure(err);
  }
  entry.kernel_backing = std::pair{fuse_dev_fd, opened.value()};
  ++impl_->active_backings;
  return core::Result<PassthroughOpenOut>::success(PassthroughOpenOut{
      entry.backing.backing_inode, opened.value(),
      kFopenPassthrough | kFopenKeepCache, true, false, true, "passthrough=on"});
}

core::Error GenerationStore::revoke(GenerationKey key) {
  if (!valid_key(key)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (const auto found = impl_->entries.find(key); found != impl_->entries.end()) {
    impl_->close_entry_resources(found->second);
    impl_->entries.erase(found);
  }
  return {};
}

core::Error GenerationStore::generation_changed(std::uint64_t inode, GenerationKey current) {
  if (inode == 0 || current.inode != inode || !valid_key(current)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (auto latest = impl_->newest.find(inode);
      latest != impl_->newest.end() && !newer_or_equal(current, latest->second)) {
    return {ESTALE};
  }
  for (auto it = impl_->entries.lower_bound(GenerationKey{inode, 0, 0});
       it != impl_->entries.end() && it->first.inode == inode;) {
    if (it->first != current) {
      impl_->close_entry_resources(it->second);
      it = impl_->entries.erase(it);
    } else {
      ++it;
    }
  }
  impl_->newest.insert_or_assign(inode, current);
  return {};
}

void GenerationStore::clear() noexcept { std::lock_guard lock(impl_->mutex); impl_->clear_locked(); }
std::size_t GenerationStore::size() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->entries.size(); }
std::size_t GenerationStore::active_backing_count() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->active_backings;
}

core::Result<ImmutableGeneration> make_generation(
    GenerationKey key, std::string_view backing_path, bool complete,
    bool immutable, Materialization materialization) {
  if (backing_path.empty() || backing_path.find('\0') != std::string_view::npos) {
    return core::Result<ImmutableGeneration>::failure(EINVAL);
  }
  const std::string path_str(backing_path);
  int open_flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
  open_flags |= O_NOFOLLOW;
#endif
  const int raw_fd = ::open(path_str.c_str(), open_flags);
  if (raw_fd < 0) return core::Result<ImmutableGeneration>::failure(errno);
  auto fd_owner = std::make_shared<BackingFd>(raw_fd);
  struct stat st {};
  if (::fstat(fd_owner->fd(), &st) < 0) return core::Result<ImmutableGeneration>::failure(errno);
  if (!S_ISREG(st.st_mode) || st.st_size < 0) return core::Result<ImmutableGeneration>::failure(EINVAL);
  const auto [msec, mnsec] = extract_mtime(st);
  return core::Result<ImmutableGeneration>::success(ImmutableGeneration{
      key,
      BackingFile{path_str, std::move(fd_owner), static_cast<std::uint64_t>(st.st_size),
                  static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino),
                  msec, mnsec, std::nullopt},
      complete, immutable, materialization});
}

core::Result<ImmutableGeneration> make_generation_verified(
    GenerationKey key, std::string_view backing_path,
    const platform::crypto::Digest256& expected_blake3, bool complete,
    bool immutable, Materialization materialization) {
  auto gen = make_generation(key, backing_path, complete, immutable, materialization);
  if (!gen) return gen;
  platform::crypto::Blake3Hasher hasher;
  std::array<std::byte, kVerifyChunkBytes> chunk{};
  std::uint64_t cursor = 0;
  const std::uint64_t total = gen.value().backing.size_bytes;
  while (cursor < total) {
    const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), total - cursor));
    const ssize_t n = ::pread(gen.value().backing.fd->fd(), chunk.data(), want, static_cast<off_t>(cursor));
    if (n < 0) {
      if (errno == EINTR) continue;
      return core::Result<ImmutableGeneration>::failure(errno);
    }
    if (n == 0) return core::Result<ImmutableGeneration>::failure(ESTALE);
    hasher.update(std::span<const std::byte>(chunk.data(), static_cast<std::size_t>(n)));
    cursor += static_cast<std::uint64_t>(n);
  }
  if (hasher.finalize() != expected_blake3) return core::Result<ImmutableGeneration>::failure(EBADMSG);
  if (const core::Error recheck = gen.value().backing.verify_unchanged()) {
    return core::Result<ImmutableGeneration>::failure(recheck.number);
  }
  gen.value().backing.verified_digest = expected_blake3;
  return gen;
}

struct FastPathDispatch::Impl {
  struct Entry { std::uint64_t process_generation{}; bool recalling{}; };
  struct Use { GenerationKey key{}; std::uint64_t process_generation{}; std::size_t budget_reserved{}; bool revoked{}; };

  Impl(FallbackRead fb, FastPathOptions opts)
      : store(opts.metrics_and_budget, std::move(opts.ioctl_ops)),
        fallback(std::move(fb)),
        metrics_and_budget(opts.metrics_and_budget),
        fuse_dev_fd(opts.fuse_dev_fd),
        requested(opts.requested),
        capabilities(opts.capabilities_override ? *opts.capabilities_override : probe_passthrough_capabilities()),
        active_selection(select_passthrough_mode(capabilities, requested)) {}
  ~Impl() { release_all_uses_budget(); }

  mutable std::mutex mutex;
  GenerationStore store;
  FallbackRead fallback;
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  int fuse_dev_fd{-1};
  bool requested{true};
  PassthroughCapabilities capabilities{};
  PassthroughSelection active_selection{};
  std::map<GenerationKey, Entry, KeyLess> entries;
  std::map<GenerationKey, bool, KeyLess> revoked;
  std::map<std::uint64_t, Use> uses;
  std::set<LeaseKey, LeaseKeyLess> lease_index;
  std::optional<std::pair<std::uint64_t, GenerationKey>> pending_recall;
  std::map<std::uint64_t, GenerationKey> newest;
  std::uint64_t process_generation{}, next_ticket{1}, acknowledged{};
  DispatchStats counters{};
  RevocationCause cause{RevocationCause::none};
  bool healthy{};

  bool used(GenerationKey key) const noexcept {
    const auto it = lease_index.lower_bound(LeaseKey{key, 0});
    return it != lease_index.end() && it->key == key;
  }

  void revoke_inode_leases_locked(std::uint64_t inode, GenerationKey keep) noexcept {
    for (auto it = lease_index.lower_bound(LeaseKey{GenerationKey{inode, 0, 0}, 0});
         it != lease_index.end() && it->key.inode == inode; ++it) {
      if (it->key != keep) {
        if (auto uit = uses.find(it->ticket); uit != uses.end()) uit->second.revoked = true;
      }
    }
  }

  void release_all_uses_budget() noexcept {
    if (metrics_and_budget == nullptr) return;
    for (auto& [ticket, use] : uses) {
      (void)ticket;
      if (use.budget_reserved > 0) {
        metrics_and_budget->memory_budget().release_bytes(use.budget_reserved);
        use.budget_reserved = 0;
      }
    }
  }

  void drop(GenerationKey key, RevocationCause why) {
    entries.erase(key);
    revoked.insert_or_assign(key, true);
    (void)store.revoke(key);
    cause = why;
  }

  core::Result<PassthroughOpenOut> open_passthrough_locked(GenerationKey key) {
    if (!active_selection.enabled) {
      ++counters.passthrough_fallbacks;
      return core::Result<PassthroughOpenOut>::success(
          PassthroughOpenOut{0, 0, 0, false, false, false, active_selection.status_reason});
    }
    auto res = store.open_passthrough(key, fuse_dev_fd);
    if (res) {
      active_selection.enabled = res.value().fopen_passthrough;
      active_selection.status_reason = res.value().status_reason;
      if (res.value().fopen_passthrough) {
        ++counters.passthrough_opens;
      } else {
        if (res.value().status_reason == "passthrough=off:eperm") {
          active_selection.failure = PassthroughFailure::ioctl_eperm;
        } else if (res.value().status_reason == "passthrough=off:no_fuse_device") {
          active_selection.failure = PassthroughFailure::no_fuse_device;
        } else {
          active_selection.failure = PassthroughFailure::ioctl_enosys;
        }
        ++counters.passthrough_fallbacks;
      }
    }
    return res;
  }
};

FastPathDispatch::FastPathDispatch(FallbackRead fb, platform::ports::MetricsAndBudgetPort* mb, int dev_fd)
    : FastPathDispatch(std::move(fb), FastPathOptions{mb, dev_fd, true, std::nullopt, {}}) {}
FastPathDispatch::FastPathDispatch(FallbackRead fb, FastPathOptions opts)
    : impl_(std::make_unique<Impl>(std::move(fb), std::move(opts))) {}
FastPathDispatch::~FastPathDispatch() = default;
FastPathDispatch::FastPathDispatch(FastPathDispatch&&) noexcept = default;
FastPathDispatch& FastPathDispatch::operator=(FastPathDispatch&&) noexcept = default;

core::Error FastPathDispatch::restore(std::uint64_t process_generation) {
  if (process_generation == 0) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->uses.empty()) return {EBUSY};
  if (impl_->process_generation != 0 && process_generation <= impl_->process_generation) return {ESTALE};
  impl_->store.clear();
  impl_->entries.clear();
  impl_->revoked.clear();
  impl_->newest.clear();
  impl_->lease_index.clear();
  impl_->pending_recall.reset();
  impl_->acknowledged = 0;
  impl_->process_generation = process_generation;
  impl_->active_selection = select_passthrough_mode(impl_->capabilities, impl_->requested);
  impl_->cause = RevocationCause::none;
  impl_->healthy = true;
  return {};
}

core::Error FastPathDispatch::publish(ImmutableGeneration generation) {
  if (!generation.eligible()) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return {ENOTCONN};
  const GenerationKey key = generation.key;
  if (impl_->revoked.contains(key)) return {ESTALE};
  const auto latest = impl_->newest.find(key.inode);
  if (latest != impl_->newest.end() && strictly_older(key, latest->second)) return {ESTALE};
  if (const core::Error stored = impl_->store.publish(std::move(generation))) return stored;
  if (latest != impl_->newest.end() && latest->second != key) {
    for (auto it = impl_->entries.lower_bound(GenerationKey{key.inode, 0, 0});
         it != impl_->entries.end() && it->first.inode == key.inode;) {
      if (it->first != key) {
        (void)impl_->store.revoke(it->first);
        impl_->revoked.insert_or_assign(it->first, true);
        it = impl_->entries.erase(it);
      } else {
        ++it;
      }
    }
    impl_->revoke_inode_leases_locked(key.inode, key);
    impl_->cause = RevocationCause::generation_change;
  }
  impl_->entries.insert_or_assign(key, Impl::Entry{impl_->process_generation, false});
  impl_->newest.insert_or_assign(key.inode, key);
  return {};
}

core::Result<ReadLease> FastPathDispatch::begin_read(GenerationKey key) {
  if (!valid_key(key)) return core::Result<ReadLease>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) {
    ++impl_->counters.rejected_reads;
    return core::Result<ReadLease>::failure(ENOTCONN);
  }
  const auto entry = impl_->entries.find(key);
  if (entry == impl_->entries.end()) {
    const auto latest = impl_->newest.find(key.inode);
    if (impl_->revoked.contains(key) || (latest != impl_->newest.end() && latest->second != key)) {
      ++impl_->counters.rejected_reads;
      return core::Result<ReadLease>::failure(ESTALE);
    }
    ++impl_->counters.fallback_reads;
    return core::Result<ReadLease>::failure(ENOENT);
  }
  if (entry->second.recalling || entry->second.process_generation != impl_->process_generation) {
    ++impl_->counters.rejected_reads;
    return core::Result<ReadLease>::failure(ESTALE);
  }
  if (impl_->next_ticket == 0 || impl_->next_ticket == std::numeric_limits<std::uint64_t>::max()) {
    return core::Result<ReadLease>::failure(EOVERFLOW);
  }
  std::size_t reserved = 0;
  if (impl_->metrics_and_budget != nullptr) {
    const auto st = impl_->metrics_and_budget->memory_budget().try_reserve_bytes(kLeaseBudgetBytes);
    if (!st.ok()) {
      ++impl_->counters.rejected_reads;
      return core::Result<ReadLease>::failure(port_err_to_errno(st.error()));
    }
    reserved = kLeaseBudgetBytes;
  }
  const std::uint64_t ticket = impl_->next_ticket++;
  impl_->uses.emplace(ticket, Impl::Use{key, impl_->process_generation, reserved, false});
  impl_->lease_index.insert(LeaseKey{key, ticket});
  ++impl_->counters.fast_reads;
  return core::Result<ReadLease>::success({ticket, key});
}

core::Result<PassthroughOpenOut> FastPathDispatch::open_passthrough(ReadLease lease) {
  if (lease.ticket == 0 || !valid_key(lease.key)) return core::Result<PassthroughOpenOut>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  const auto use = impl_->uses.find(lease.ticket);
  if (use == impl_->uses.end() || use->second.key != lease.key) {
    return core::Result<PassthroughOpenOut>::failure(ESTALE);
  }
  const auto entry = impl_->entries.find(lease.key);
  if (!impl_->healthy || use->second.revoked || entry == impl_->entries.end() ||
      entry->second.recalling || use->second.process_generation != impl_->process_generation) {
    return core::Result<PassthroughOpenOut>::failure(!impl_->healthy ? ENOTCONN : ESTALE);
  }
  return impl_->open_passthrough_locked(lease.key);
}

core::Result<PassthroughOpenOut> FastPathDispatch::open_passthrough(GenerationKey key) {
  if (!valid_key(key)) return core::Result<PassthroughOpenOut>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return core::Result<PassthroughOpenOut>::failure(ENOTCONN);
  const auto entry = impl_->entries.find(key);
  if (entry == impl_->entries.end()) {
    return core::Result<PassthroughOpenOut>::failure(impl_->revoked.contains(key) ? ESTALE : ENOENT);
  }
  if (entry->second.recalling || entry->second.process_generation != impl_->process_generation) {
    return core::Result<PassthroughOpenOut>::failure(ESTALE);
  }
  return impl_->open_passthrough_locked(key);
}

core::Result<ReadResult> FastPathDispatch::read(ReadLease lease, std::uint64_t offset, std::size_t size) {
  if (lease.ticket == 0 || !valid_key(lease.key)) return core::Result<ReadResult>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  const auto use = impl_->uses.find(lease.ticket);
  if (use == impl_->uses.end() || use->second.key != lease.key) return core::Result<ReadResult>::failure(ESTALE);
  const auto entry = impl_->entries.find(lease.key);
  if (!impl_->healthy || use->second.revoked || entry == impl_->entries.end() ||
      entry->second.recalling || use->second.process_generation != impl_->process_generation) {
    return core::Result<ReadResult>::failure(!impl_->healthy ? ENOTCONN : ESTALE);
  }
  auto bytes = impl_->store.read(lease.key, offset, size);
  if (!bytes) return core::Result<ReadResult>::failure(bytes.error().number);
  return core::Result<ReadResult>::success({std::move(bytes.value()), Route::fast_path, lease.key});
}

core::Result<ReadResult> FastPathDispatch::read(GenerationKey key, std::uint64_t offset, std::size_t size) {
  auto lease = begin_read(key);
  if (lease) {
    auto result = read(lease.value(), offset, size);
    const core::Error finished = finish_read(lease.value());
    return (result && finished) ? core::Result<ReadResult>::failure(finished.number) : result;
  }
  if (lease.error().number != ENOENT) return core::Result<ReadResult>::failure(lease.error().number);
  FallbackRead fallback;
  std::uint64_t observed_process{};
  std::optional<GenerationKey> observed_latest;
  platform::ports::MetricsAndBudgetPort* port = nullptr;
  {
    std::lock_guard lock(impl_->mutex);
    if (!impl_->healthy) return core::Result<ReadResult>::failure(ENOTCONN);
    const auto latest = impl_->newest.find(key.inode);
    if (latest != impl_->newest.end() && latest->second != key) return core::Result<ReadResult>::failure(ESTALE);
    fallback = impl_->fallback;
    observed_process = impl_->process_generation;
    port = impl_->metrics_and_budget;
    if (latest != impl_->newest.end()) observed_latest = latest->second;
  }
  if (!fallback) return core::Result<ReadResult>::failure(ENOENT);
  const auto start = std::chrono::steady_clock::now();
  ScopedBudgetReserve fb_budget(port, size);
  if (fb_budget.error() != 0) return core::Result<ReadResult>::failure(fb_budget.error());
  auto bytes = fallback(key, offset, size);
  if (!bytes) return core::Result<ReadResult>::failure(bytes.error().number);
  {
    std::lock_guard lock(impl_->mutex);
    const auto latest = impl_->newest.find(key.inode);
    if (!impl_->healthy || impl_->process_generation != observed_process) {
      return core::Result<ReadResult>::failure(ENOTCONN);
    }
    if (impl_->revoked.contains(key) || (latest != impl_->newest.end() && latest->second != key) ||
        (observed_latest.has_value() != (latest != impl_->newest.end()))) {
      return core::Result<ReadResult>::failure(ESTALE);
    }
  }
  observe_read_metric(port, start, bytes.value().size(), bytes.value().size());
  return core::Result<ReadResult>::success({std::move(bytes.value()), Route::fallback, key});
}

core::Error FastPathDispatch::write(GenerationKey, std::uint64_t, std::span<const std::byte>) { return {EROFS}; }

core::Error FastPathDispatch::finish_read(ReadLease lease) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->uses.find(lease.ticket);
  if (found == impl_->uses.end()) return {ENOENT};
  if (found->second.key != lease.key) return {EINVAL};
  if (impl_->metrics_and_budget != nullptr && found->second.budget_reserved > 0) {
    impl_->metrics_and_budget->memory_budget().release_bytes(found->second.budget_reserved);
  }
  impl_->lease_index.erase(LeaseKey{lease.key, lease.ticket});
  impl_->uses.erase(found);
  return {};
}

core::Error FastPathDispatch::recall(std::uint64_t sequence, GenerationKey key) {
  if (sequence == 0 || !valid_key(key)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return {ENOTCONN};
  if (sequence <= impl_->acknowledged) return {};
  if (impl_->pending_recall && *impl_->pending_recall != std::pair{sequence, key}) return {EBUSY};
  impl_->pending_recall = std::pair{sequence, key};
  if (const auto found = impl_->entries.find(key); found != impl_->entries.end()) found->second.recalling = true;
  if (impl_->used(key)) return {EBUSY};
  impl_->drop(key, RevocationCause::recall);
  impl_->acknowledged = sequence;
  impl_->pending_recall.reset();
  return {};
}

core::Error FastPathDispatch::generation_changed(std::uint64_t inode, GenerationKey current) {
  if (inode == 0 || current.inode != inode || !valid_key(current)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return {ENOTCONN};
  if (const auto latest = impl_->newest.find(inode);
      latest != impl_->newest.end() && strictly_older(current, latest->second)) {
    return {ESTALE};
  }
  for (auto it = impl_->entries.lower_bound(GenerationKey{inode, 0, 0});
       it != impl_->entries.end() && it->first.inode == inode;) {
    if (it->first != current) {
      (void)impl_->store.revoke(it->first);
      impl_->revoked.insert_or_assign(it->first, true);
      it = impl_->entries.erase(it);
      impl_->cause = RevocationCause::generation_change;
    } else {
      ++it;
    }
  }
  impl_->revoke_inode_leases_locked(inode, current);
  impl_->newest.insert_or_assign(inode, current);
  return {};
}

core::Error FastPathDispatch::process_failed() {
  std::lock_guard lock(impl_->mutex);
  if (!impl_->healthy) return {};
  impl_->healthy = false;
  impl_->cause = RevocationCause::process_failure;
  for (auto& [t, use] : impl_->uses) { (void)t; use.revoked = true; }
  impl_->entries.clear();
  impl_->revoked.clear();
  impl_->store.clear();
  impl_->pending_recall.reset();
  return {};
}

bool FastPathDispatch::healthy() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->healthy; }
std::uint64_t FastPathDispatch::process_generation() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->process_generation; }
std::uint64_t FastPathDispatch::acknowledged_recall() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->acknowledged; }
RevocationCause FastPathDispatch::last_revocation() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->cause; }
DispatchStats FastPathDispatch::stats() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->counters; }
std::size_t FastPathDispatch::in_flight() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->uses.size(); }
std::size_t FastPathDispatch::size() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->entries.size(); }
std::size_t FastPathDispatch::active_backing_count() const noexcept { std::lock_guard lock(impl_->mutex); return impl_->store.active_backing_count(); }
std::string FastPathDispatch::passthrough_status() const { std::lock_guard lock(impl_->mutex); return impl_->active_selection.status_reason; }
PassthroughSelection FastPathDispatch::selection() const { std::lock_guard lock(impl_->mutex); return impl_->active_selection; }

}  // namespace harnessfs::client::passthrough
