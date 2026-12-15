#include "harnessfs/platform/wal/posix_io.hpp"

#include "harnessfs/platform/crypto/random.hpp"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <string>

namespace harnessfs::platform::wal {
namespace {

WalErrc map_open_errno(int err) noexcept {
  switch (err) {
    case ELOOP:
      return WalErrc::symlink_rejected;
    case ENOENT:
      return WalErrc::not_found;
    case EEXIST:
      return WalErrc::already_exists;
    case ENOTDIR:
      return WalErrc::not_a_directory;
    default:
      return WalErrc::io_error;
  }
}

std::string errno_message(std::string_view prefix, int err) {
  std::string msg(prefix);
  msg.append(": ");
  msg.append(std::strerror(err));
  return msg;
}

bool check_offset_bounds(std::uint64_t offset, std::size_t size) noexcept {
  const auto off_max =
      static_cast<std::uint64_t>(std::numeric_limits<off_t>::max());
  if (offset > off_max) {
    return false;
  }
  const auto sz_u64 = static_cast<std::uint64_t>(size);
  return sz_u64 <= off_max - offset;
}

Status sync_fd_raw(int fd, bool data_only, SyncMode mode) noexcept {
  if (fd < 0) {
    return Status::failure(WalErrc::invalid_argument, EBADF,
                           "invalid file descriptor for sync");
  }
#if defined(__APPLE__)
  if (mode == SyncMode::full_barrier) {
    bool fell_back = false;
    while (::fcntl(fd, F_FULLFSYNC) != 0) {
      const int err = errno;
      if (err == EINTR) {
        continue;
      }
      if (err == ENOTTY || err == EINVAL || err == ENOTSUP) {
        fell_back = true;
        break;
      }
      return Status::failure(WalErrc::io_error, err,
                             errno_message("F_FULLFSYNC failed", err));
    }
    if (!fell_back) {
      return Status::success();
    }
  }
#else
  (void)mode;
#endif
  for (;;) {
    int rc = 0;
#if defined(__linux__)
    rc = data_only ? ::fdatasync(fd) : ::fsync(fd);
#else
    (void)data_only;
    rc = ::fsync(fd);
#endif
    if (rc == 0) {
      return Status::success();
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    return Status::failure(WalErrc::io_error, err,
                           errno_message("sync failed", err));
  }
}

Status ensure_directory_tree(const std::string& clean_dir,
                             bool create_if_missing, SyncMode mode) {
  struct stat st{};
  if (::lstat(clean_dir.c_str(), &st) == 0) {
    if (S_ISLNK(st.st_mode)) {
      return Status::failure(WalErrc::symlink_rejected, ELOOP,
                             "directory path is a symlink");
    }
    if (!S_ISDIR(st.st_mode)) {
      return Status::failure(WalErrc::not_a_directory, ENOTDIR,
                             "path exists and is not a directory");
    }
    return Status::success();
  }

  const int lstat_err = errno;
  if (lstat_err != ENOENT) {
    return Status::failure(map_open_errno(lstat_err), lstat_err,
                           errno_message("lstat directory failed", lstat_err));
  }
  if (!create_if_missing) {
    return Status::failure(WalErrc::not_found, ENOENT,
                           "directory does not exist");
  }

  const std::filesystem::path p(clean_dir);
  const std::filesystem::path parent = p.parent_path();
  const std::string parent_str = parent.string();

  if (!parent_str.empty() && parent_str != clean_dir) {
    struct stat parent_st{};
    if (::lstat(parent_str.c_str(), &parent_st) != 0) {
      const int p_err = errno;
      if (p_err != ENOENT) {
        return Status::failure(map_open_errno(p_err), p_err,
                               errno_message("lstat parent failed", p_err));
      }
      Status rec = ensure_directory_tree(parent_str, true, mode);
      if (!rec) {
        return rec;
      }
    }
  }

  if (::mkdir(clean_dir.c_str(), 0700) == 0) {
    const std::string sync_parent = parent_str.empty() ? "." : parent_str;
    if (sync_parent != clean_dir) {
      int raw_pfd = -1;
      for (;;) {
        raw_pfd = ::open(sync_parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (raw_pfd >= 0 || errno != EINTR) {
          break;
        }
      }
      if (raw_pfd < 0) {
        const int err = errno;
        return Status::failure(map_open_errno(err), err,
                               errno_message("open parent dir for sync", err));
      }
      UniqueFd pfd(raw_pfd);
      Status st_sync = sync_dir(pfd.get(), mode);
      if (!st_sync) {
        return st_sync;
      }
    }
    return Status::success();
  }

  const int mkdir_err = errno;
  if (mkdir_err == EEXIST) {
    if (::lstat(clean_dir.c_str(), &st) == 0) {
      if (S_ISLNK(st.st_mode)) {
        return Status::failure(WalErrc::symlink_rejected, ELOOP,
                               "directory path became a symlink");
      }
      if (!S_ISDIR(st.st_mode)) {
        return Status::failure(WalErrc::not_a_directory, ENOTDIR,
                               "path exists and is not a directory");
      }
      return Status::success();
    }
  }
  return Status::failure(map_open_errno(mkdir_err), mkdir_err,
                         errno_message("mkdir failed", mkdir_err));
}

}  // namespace

void UniqueFd::reset(int new_fd) noexcept {
  if (fd_ >= 0) {
    ::close(fd_);
  }
  fd_ = new_fd;
}

Status UniqueFd::close_checked() noexcept {
  if (fd_ < 0) {
    return Status::success();
  }
  const int old = fd_;
  fd_ = -1;
  if (::close(old) != 0) {
    const int err = errno;
    if (err != EINTR) {
      return Status::failure(WalErrc::io_error, err,
                             errno_message("close failed", err));
    }
  }
  return Status::success();
}

FileLock::~FileLock() { (void)release(); }

FileLock::FileLock(FileLock&& other) noexcept
    : fd_(std::move(other.fd_)), mode_(other.mode_) {}

FileLock& FileLock::operator=(FileLock&& other) noexcept {
  if (this != &other) {
    (void)release();
    fd_ = std::move(other.fd_);
    mode_ = other.mode_;
  }
  return *this;
}

Status FileLock::release() noexcept {
  if (!fd_.valid()) {
    return Status::success();
  }
  while (::flock(fd_.get(), LOCK_UN) != 0) {
    if (errno == EINTR) {
      continue;
    }
    break;
  }
  return fd_.close_checked();
}

Result<FileLock> FileLock::acquire(int dir_fd, std::string_view lock_filename,
                                   LockMode mode) {
  if (dir_fd < 0 || !is_valid_entry_name(lock_filename)) {
    return Result<FileLock>::failure(WalErrc::invalid_argument, EINVAL,
                                     "invalid directory fd or lock filename");
  }

  const std::string name_str(lock_filename);
  struct stat pre_st{};
  const bool existed =
      (::fstatat(dir_fd, name_str.c_str(), &pre_st, AT_SYMLINK_NOFOLLOW) == 0);

  auto fd_res = openat_rw_create_nofollow(dir_fd, lock_filename, 0600);
  if (!fd_res) {
    return Result<FileLock>::failure(fd_res.error());
  }
  UniqueFd fd = std::move(fd_res.value());

  if (!existed) {
    Status sync_st = sync_dir(dir_fd, SyncMode::standard);
    if (!sync_st) {
      return Result<FileLock>::failure(sync_st.error());
    }
  }

  int op = LOCK_EX | LOCK_NB;
  switch (mode) {
    case LockMode::exclusive_nonblocking:
      op = LOCK_EX | LOCK_NB;
      break;
    case LockMode::exclusive_blocking:
      op = LOCK_EX;
      break;
    case LockMode::shared_nonblocking:
      op = LOCK_SH | LOCK_NB;
      break;
    case LockMode::shared_blocking:
      op = LOCK_SH;
      break;
  }

  for (;;) {
    if (::flock(fd.get(), op) == 0) {
      break;
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    if (err == EWOULDBLOCK || err == EAGAIN) {
      return Result<FileLock>::failure(WalErrc::lock_busy, err,
                                       "lock is currently held by another owner");
    }
    return Result<FileLock>::failure(WalErrc::io_error, err,
                                     errno_message("flock failed", err));
  }

  return Result<FileLock>::success(FileLock(std::move(fd), mode));
}

std::string normalize_dir_path(std::string_view path) {
  std::string out(path);
  for (;;) {
    if (out.size() > 1 && out.back() == '/') {
      out.pop_back();
    } else if (out.size() >= 2 && out[out.size() - 2] == '/' &&
               out.back() == '.') {
      out.resize(out.size() == 2 ? 1 : out.size() - 2);
    } else {
      break;
    }
  }
  return out;
}

bool is_valid_entry_name(std::string_view name) noexcept {
  if (name.empty() || name == "." || name == "..") {
    return false;
  }
  for (char c : name) {
    if (c == '/' || c == '\0') {
      return false;
    }
  }
  return true;
}

Result<UniqueFd> open_directory_nofollow(const std::filesystem::path& dir,
                                         bool create_if_missing,
                                         SyncMode mode) {
  const std::string clean = normalize_dir_path(dir.string());
  if (clean.empty()) {
    return Result<UniqueFd>::failure(WalErrc::invalid_argument, EINVAL,
                                     "empty directory path");
  }

  Status tree_st = ensure_directory_tree(clean, create_if_missing, mode);
  if (!tree_st) {
    return Result<UniqueFd>::failure(tree_st.error());
  }

  int raw_fd = -1;
  for (;;) {
    raw_fd = ::open(clean.c_str(),
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (raw_fd >= 0 || errno != EINTR) {
      break;
    }
  }
  if (raw_fd < 0) {
    const int err = errno;
    struct stat lst{};
    if (::lstat(clean.c_str(), &lst) == 0 && S_ISLNK(lst.st_mode)) {
      return Result<UniqueFd>::failure(WalErrc::symlink_rejected, ELOOP,
                                       "directory path is a symlink");
    }
    return Result<UniqueFd>::failure(map_open_errno(err), err,
                                     errno_message("open directory failed", err));
  }

  UniqueFd fd(raw_fd);
  struct stat st{};
  if (::fstat(fd.get(), &st) != 0) {
    const int err = errno;
    return Result<UniqueFd>::failure(WalErrc::io_error, err,
                                     errno_message("fstat directory failed", err));
  }
  if (!S_ISDIR(st.st_mode)) {
    return Result<UniqueFd>::failure(WalErrc::not_a_directory, ENOTDIR,
                                     "opened path is not a directory");
  }
  return Result<UniqueFd>::success(std::move(fd));
}

Result<UniqueFd> openat_regular_nofollow(int dir_fd, std::string_view name,
                                         int open_flags,
                                         std::uint32_t create_mode) {
  if (dir_fd < 0 || !is_valid_entry_name(name)) {
    return Result<UniqueFd>::failure(WalErrc::invalid_argument, EINVAL,
                                     "invalid dir_fd or entry name");
  }

  const std::string name_str(name);
  struct stat pre_st{};
  if (::fstatat(dir_fd, name_str.c_str(), &pre_st, AT_SYMLINK_NOFOLLOW) == 0) {
    if (S_ISLNK(pre_st.st_mode)) {
      return Result<UniqueFd>::failure(WalErrc::symlink_rejected, ELOOP,
                                       "entry is a symlink");
    }
    if (!S_ISREG(pre_st.st_mode)) {
      return Result<UniqueFd>::failure(WalErrc::not_a_regular_file, EINVAL,
                                       "entry is not a regular file");
    }
  } else if (errno != ENOENT) {
    const int err = errno;
    return Result<UniqueFd>::failure(map_open_errno(err), err,
                                     errno_message("fstatat failed", err));
  }

  const int flags = open_flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
  int raw_fd = -1;
  for (;;) {
    raw_fd = ::openat(dir_fd, name_str.c_str(), flags,
                      static_cast<mode_t>(create_mode));
    if (raw_fd >= 0 || errno != EINTR) {
      break;
    }
  }
  if (raw_fd < 0) {
    const int err = errno;
    if (err == ENXIO) {
      return Result<UniqueFd>::failure(WalErrc::not_a_regular_file, err,
                                       "entry is not a regular file");
    }
    return Result<UniqueFd>::failure(map_open_errno(err), err,
                                     errno_message("openat failed", err));
  }

  UniqueFd fd(raw_fd);
  struct stat st{};
  if (::fstat(fd.get(), &st) != 0) {
    const int err = errno;
    return Result<UniqueFd>::failure(WalErrc::io_error, err,
                                     errno_message("fstat failed", err));
  }
  if (!S_ISREG(st.st_mode)) {
    return Result<UniqueFd>::failure(WalErrc::not_a_regular_file, EINVAL,
                                     "opened entry is not a regular file");
  }

  const int cur_flags = ::fcntl(fd.get(), F_GETFL, 0);
  if (cur_flags >= 0 && (cur_flags & O_NONBLOCK) != 0) {
    (void)::fcntl(fd.get(), F_SETFL, cur_flags & ~O_NONBLOCK);
  }
  return Result<UniqueFd>::success(std::move(fd));
}

Result<UniqueFd> openat_rw_create_nofollow(int dir_fd, std::string_view name,
                                           std::uint32_t create_mode) {
  return openat_regular_nofollow(dir_fd, name, O_RDWR | O_CREAT, create_mode);
}

Result<UniqueFd> openat_readonly_nofollow(int dir_fd, std::string_view name) {
  return openat_regular_nofollow(dir_fd, name, O_RDONLY, 0);
}

Result<std::uint64_t> regular_file_size(int fd) {
  if (fd < 0) {
    return Result<std::uint64_t>::failure(WalErrc::invalid_argument, EBADF,
                                          "invalid file descriptor");
  }
  struct stat st{};
  if (::fstat(fd, &st) != 0) {
    const int err = errno;
    return Result<std::uint64_t>::failure(WalErrc::io_error, err,
                                          errno_message("fstat failed", err));
  }
  if (!S_ISREG(st.st_mode)) {
    return Result<std::uint64_t>::failure(WalErrc::not_a_regular_file, EINVAL,
                                          "fd is not a regular file");
  }
  if (st.st_size < 0) {
    return Result<std::uint64_t>::failure(WalErrc::io_error, EOVERFLOW,
                                          "negative file size");
  }
  return Result<std::uint64_t>::success(static_cast<std::uint64_t>(st.st_size));
}

Result<std::size_t> pread_up_to(int fd, std::span<std::byte> dst,
                                std::uint64_t offset) {
  if (fd < 0) {
    return Result<std::size_t>::failure(WalErrc::invalid_argument, EBADF,
                                        "invalid fd for pread");
  }
  if (!check_offset_bounds(offset, dst.size())) {
    return Result<std::size_t>::failure(WalErrc::invalid_argument, EOVERFLOW,
                                        "pread offset/size exceeds off_t");
  }
  std::size_t total = 0;
  while (total < dst.size()) {
    const std::size_t chunk = std::min(dst.size() - total, kMaxIoChunkBytes);
    const ssize_t n =
        ::pread(fd, dst.data() + total, chunk,
                static_cast<off_t>(offset + static_cast<std::uint64_t>(total)));
    if (n > 0) {
      total += static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      break;
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    return Result<std::size_t>::failure(WalErrc::io_error, err,
                                        errno_message("pread failed", err));
  }
  return Result<std::size_t>::success(total);
}

Status pread_all(int fd, std::span<std::byte> dst, std::uint64_t offset) {
  auto res = pread_up_to(fd, dst, offset);
  if (!res) {
    return Status::failure(res.error());
  }
  if (res.value() != dst.size()) {
    return Status::failure(WalErrc::unexpected_eof, 0,
                           "unexpected EOF during pread_all");
  }
  return Status::success();
}

Status pwrite_all(int fd, std::span<const std::byte> src,
                  std::uint64_t offset) {
  if (fd < 0) {
    return Status::failure(WalErrc::invalid_argument, EBADF,
                           "invalid fd for pwrite");
  }
  if (!check_offset_bounds(offset, src.size())) {
    return Status::failure(WalErrc::invalid_argument, EOVERFLOW,
                           "pwrite offset/size exceeds off_t");
  }
  std::size_t total = 0;
  while (total < src.size()) {
    const std::size_t chunk = std::min(src.size() - total, kMaxIoChunkBytes);
    const ssize_t n =
        ::pwrite(fd, src.data() + total, chunk,
                 static_cast<off_t>(offset + static_cast<std::uint64_t>(total)));
    if (n > 0) {
      total += static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      return Status::failure(WalErrc::short_write, EIO,
                             "pwrite returned zero bytes");
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    return Status::failure(WalErrc::io_error, err,
                           errno_message("pwrite failed", err));
  }
  return Status::success();
}

Status read_all(int fd, std::span<std::byte> dst) {
  if (fd < 0) {
    return Status::failure(WalErrc::invalid_argument, EBADF,
                           "invalid fd for read");
  }
  std::size_t total = 0;
  while (total < dst.size()) {
    const std::size_t chunk = std::min(dst.size() - total, kMaxIoChunkBytes);
    const ssize_t n = ::read(fd, dst.data() + total, chunk);
    if (n > 0) {
      total += static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      return Status::failure(WalErrc::unexpected_eof, 0,
                             "unexpected EOF during read_all");
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    return Status::failure(WalErrc::io_error, err,
                           errno_message("read failed", err));
  }
  return Status::success();
}

Status write_all(int fd, std::span<const std::byte> src) {
  if (fd < 0) {
    return Status::failure(WalErrc::invalid_argument, EBADF,
                           "invalid fd for write");
  }
  std::size_t total = 0;
  while (total < src.size()) {
    const std::size_t chunk = std::min(src.size() - total, kMaxIoChunkBytes);
    const ssize_t n = ::write(fd, src.data() + total, chunk);
    if (n > 0) {
      total += static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      return Status::failure(WalErrc::short_write, EIO,
                             "write returned zero bytes");
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    return Status::failure(WalErrc::io_error, err,
                           errno_message("write failed", err));
  }
  return Status::success();
}

Status sync_file(int fd, SyncMode mode) {
  return sync_fd_raw(fd, /*data_only=*/true, mode);
}

Status sync_dir(int dir_fd, SyncMode mode) {
  return sync_fd_raw(dir_fd, /*data_only=*/false, mode);
}

Status truncate_file(int fd, std::uint64_t new_size) {
  if (fd < 0) {
    return Status::failure(WalErrc::invalid_argument, EBADF,
                           "invalid fd for truncate");
  }
  if (!check_offset_bounds(new_size, 0)) {
    return Status::failure(WalErrc::invalid_argument, EOVERFLOW,
                           "truncate size exceeds off_t");
  }
  for (;;) {
    if (::ftruncate(fd, static_cast<off_t>(new_size)) == 0) {
      return Status::success();
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    return Status::failure(WalErrc::io_error, err,
                           errno_message("ftruncate failed", err));
  }
}

Result<std::string> csprng_temp_name(std::string_view tag) {
  if (tag.empty() || tag.size() > 32) {
    return Result<std::string>::failure(WalErrc::invalid_argument, EINVAL,
                                        "invalid temp tag length");
  }
  for (char c : tag) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '_' || c == '-';
    if (!ok) {
      return Result<std::string>::failure(WalErrc::invalid_argument, EINVAL,
                                          "invalid character in temp tag");
    }
  }

  auto rnd = crypto::random_array<16>();
  if (!rnd) {
    return Result<std::string>::failure(WalErrc::crypto_error, 0,
                                        "CSPRNG failed for temp filename");
  }

  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(5 + tag.size() + 1 + 32);
  out.append(".tmp-");
  out.append(tag);
  out.push_back('-');
  for (crypto::Byte b : rnd.value()) {
    out.push_back(kHex[(b >> 4u) & 0x0fu]);
    out.push_back(kHex[b & 0x0fu]);
  }
  return Result<std::string>::success(std::move(out));
}

Status write_atomic_file(int dir_fd, std::string_view target_name,
                         std::span<const std::byte> data,
                         std::string_view temp_tag, SyncMode mode) {
  if (dir_fd < 0 || !is_valid_entry_name(target_name)) {
    return Status::failure(WalErrc::invalid_argument, EINVAL,
                           "invalid dir_fd or target filename");
  }

  std::string tmp_name;
  UniqueFd tmp_fd;
  constexpr int kMaxAttempts = 8;
  for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
    auto name_res = csprng_temp_name(temp_tag);
    if (!name_res) {
      return Status::failure(name_res.error());
    }
    tmp_name = std::move(name_res.value());
    int raw_fd = -1;
    for (;;) {
      raw_fd = ::openat(dir_fd, tmp_name.c_str(),
                        O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600);
      if (raw_fd >= 0 || errno != EINTR) {
        break;
      }
    }
    if (raw_fd >= 0) {
      tmp_fd.reset(raw_fd);
      break;
    }
    const int err = errno;
    if (err == EEXIST) {
      continue;
    }
    return Status::failure(map_open_errno(err), err,
                           errno_message("openat temp file failed", err));
  }
  if (!tmp_fd.valid()) {
    return Status::failure(WalErrc::already_exists, EEXIST,
                           "exhausted CSPRNG temp file attempts");
  }

  auto cleanup_temp = [&]() noexcept {
    tmp_fd.reset();
    (void)::unlinkat(dir_fd, tmp_name.c_str(), 0);
  };

  Status st = write_all(tmp_fd.get(), data);
  if (!st) {
    cleanup_temp();
    return st;
  }

  st = sync_file(tmp_fd.get(), mode);
  if (!st) {
    cleanup_temp();
    return st;
  }

  st = tmp_fd.close_checked();
  if (!st) {
    cleanup_temp();
    return st;
  }

  const std::string target_str(target_name);
  if (::renameat(dir_fd, tmp_name.c_str(), dir_fd, target_str.c_str()) != 0) {
    const int err = errno;
    cleanup_temp();
    return Status::failure(map_open_errno(err), err,
                           errno_message("renameat failed", err));
  }

  return sync_dir(dir_fd, mode);
}

Result<std::size_t> sweep_temp_orphans(int dir_fd, SyncMode mode) {
  if (dir_fd < 0) {
    return Result<std::size_t>::failure(WalErrc::invalid_argument, EBADF,
                                        "invalid dir_fd for orphan sweep");
  }

  int dup_fd = ::fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
  if (dup_fd < 0) {
    const int err = errno;
    return Result<std::size_t>::failure(WalErrc::io_error, err,
                                        errno_message("fcntl dup failed", err));
  }

  DIR* dir = ::fdopendir(dup_fd);
  if (dir == nullptr) {
    const int err = errno;
    ::close(dup_fd);
    return Result<std::size_t>::failure(WalErrc::io_error, err,
                                        errno_message("fdopendir failed", err));
  }

  struct DirCloser {
    DIR* d{nullptr};
    ~DirCloser() {
      if (d != nullptr) {
        ::closedir(d);
      }
    }
  } closer{dir};

  ::rewinddir(dir);
  std::size_t removed = 0;

  for (;;) {
    errno = 0;
    struct dirent* ent = ::readdir(dir);
    if (ent == nullptr) {
      if (errno != 0) {
        const int err = errno;
        return Result<std::size_t>::failure(WalErrc::io_error, err,
                                            errno_message("readdir failed", err));
      }
      break;
    }

    const std::string_view name(ent->d_name);
    if (name == "." || name == ".." || !name.starts_with(".tmp-")) {
      continue;
    }

    struct stat st{};
    if (::fstatat(dir_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
      const int err = errno;
      if (err == ENOENT) {
        continue;
      }
      return Result<std::size_t>::failure(WalErrc::io_error, err,
                                          errno_message("fstatat orphan", err));
    }

    if (S_ISDIR(st.st_mode)) {
      return Result<std::size_t>::failure(
          WalErrc::io_error, EISDIR,
          "unexpected .tmp-* directory encountered during orphan sweep");
    }

    if (::unlinkat(dir_fd, ent->d_name, 0) != 0) {
      const int err = errno;
      if (err == ENOENT) {
        continue;
      }
      return Result<std::size_t>::failure(WalErrc::io_error, err,
                                          errno_message("unlinkat orphan", err));
    }
    ++removed;
  }

  if (removed > 0) {
    Status sync_st = sync_dir(dir_fd, mode);
    if (!sync_st) {
      return Result<std::size_t>::failure(sync_st.error());
    }
  }

  return Result<std::size_t>::success(removed);
}

}  // namespace harnessfs::platform::wal
