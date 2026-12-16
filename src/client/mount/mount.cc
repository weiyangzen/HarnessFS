#include <harnessfs/client/core/mount.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <limits>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__linux__) && __has_include(<fuse3/fuse_lowlevel.h>)
#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 312
#endif
#include <fuse3/fuse_lowlevel.h>
#if __has_include(<linux/fs.h>)
#include <linux/fs.h>
#include <sys/ioctl.h>
#endif
#define HFS_HAS_LIBFUSE3 1
#else
#define HFS_HAS_LIBFUSE3 0
#endif

namespace harnessfs::client::core {
namespace {

constexpr std::uint32_t kInvalidUnixId = std::numeric_limits<std::uint32_t>::max();
constexpr std::int64_t kNsPerSec = 1000000000LL;
constexpr int kMaxGetGroupsAttempts = 4;
constexpr int kMaxSupplementaryGroups = 65536;

[[nodiscard]] Error parse_u32_strict(std::string_view text,
                                     std::uint32_t& out) noexcept {
  if (text.empty()) return {EINVAL};
  for (const char ch : text) {
    if (ch < '0' || ch > '9') return {EINVAL};
  }
  std::uint32_t value = 0;
  const char* const begin = text.data();
  const char* const end = begin + text.size();
  const auto [ptr, ec] = std::from_chars(begin, end, value, 10);
  if (ec != std::errc{} || ptr != end) return {EINVAL};
  out = value;
  return {};
}

[[nodiscard]] bool parse_inline_option_value(std::string_view arg,
                                             std::string_view prefix,
                                             std::string_view& value) noexcept {
  if (!arg.starts_with(prefix)) return false;
  value = arg.substr(prefix.size());
  return true;
}

}  // namespace

Error validate_mount_options(const MountOptions& options) noexcept {
  if (options.allow_other && !options.allowed_uid_range.has_value()) return {EINVAL};
  if (options.allowed_uid_range.has_value()) {
    const UidRange& range = *options.allowed_uid_range;
    if (range.min_uid > range.max_uid || range.max_uid == kInvalidUnixId) return {EINVAL};
    if (options.allow_other && range.contains(0U) && !options.root_squash) return {EINVAL};
  }
  if (options.squash_uid == kInvalidUnixId || options.squash_gid == kInvalidUnixId) return {EINVAL};
  if (options.root_squash && (options.squash_uid == 0U || options.squash_gid == 0U)) return {EINVAL};
  return {};
}

Error parse_uid_range(std::string_view text, UidRange& out) noexcept {
  if (text.empty()) return {EINVAL};
  const std::size_t sep = text.find_first_of(":-");
  std::uint32_t min_uid = 0;
  std::uint32_t max_uid = 0;
  if (sep == std::string_view::npos) {
    if (const Error err = parse_u32_strict(text, min_uid); err) return err;
    max_uid = min_uid;
  } else {
    if (const Error err = parse_u32_strict(text.substr(0, sep), min_uid); err) return err;
    if (const Error err = parse_u32_strict(text.substr(sep + 1), max_uid); err) return err;
  }
  if (min_uid > max_uid || max_uid == kInvalidUnixId) return {EINVAL};
  out = UidRange{min_uid, max_uid};
  return {};
}

Error parse_mount_options(std::span<const std::string_view> args,
                          MountOptions& out) noexcept {
  MountOptions parsed{};
  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string_view arg = args[i];
    std::string_view value;
    if (arg == "--allow-other") {
      parsed.allow_other = true;
    } else if (arg == "--root-squash") {
      parsed.root_squash = true;
    } else if (arg == "--allowed-uid-range") {
      if (i + 1 >= args.size()) return {EINVAL};
      UidRange range{};
      if (const Error err = parse_uid_range(args[++i], range); err) return err;
      parsed.allowed_uid_range = range;
    } else if (parse_inline_option_value(arg, "--allowed-uid-range=", value)) {
      UidRange range{};
      if (const Error err = parse_uid_range(value, range); err) return err;
      parsed.allowed_uid_range = range;
    } else if (arg == "--squash-uid") {
      if (i + 1 >= args.size()) return {EINVAL};
      if (const Error err = parse_u32_strict(args[++i], parsed.squash_uid); err) return err;
    } else if (parse_inline_option_value(arg, "--squash-uid=", value)) {
      if (const Error err = parse_u32_strict(value, parsed.squash_uid); err) return err;
    } else if (arg == "--squash-gid") {
      if (i + 1 >= args.size()) return {EINVAL};
      if (const Error err = parse_u32_strict(args[++i], parsed.squash_gid); err) return err;
    } else if (parse_inline_option_value(arg, "--squash-gid=", value)) {
      if (const Error err = parse_u32_strict(value, parsed.squash_gid); err) return err;
    } else {
      return {EINVAL};
    }
  }
  if (const Error err = validate_mount_options(parsed); err) return err;
  out = parsed;
  return {};
}

Error build_fuse_mount_options(std::string_view source,
                               const MountOptions& options, std::string& out) {
  out.clear();
  if (source.empty() || source.find('\0') != std::string_view::npos ||
      source.find(',') != std::string_view::npos ||
      source.find('\\') != std::string_view::npos ||
      source.find('\n') != std::string_view::npos ||
      source.find('\r') != std::string_view::npos) {
    return {EINVAL};
  }
  if (const Error err = validate_mount_options(options); err) return err;
  out = "subtype=harnessfs,fsname=";
  out.append(source);
  out.append(",default_permissions");
  if (options.allow_other) out.append(",allow_other");
  return {};
}

Error apply_mount_security_policy(const MountOptions& options,
                                  CallerContext& ctx) noexcept {
  if (const Error err = validate_mount_options(options); err) return err;
  if (options.allowed_uid_range.has_value() &&
      !options.allowed_uid_range->contains(ctx.uid)) {
    return {EACCES};
  }
  if (options.root_squash) {
    if (ctx.uid == 0U) ctx.uid = options.squash_uid;
    if (ctx.gid == 0U) ctx.gid = options.squash_gid;
    bool replaced_zero = false;
    for (std::uint32_t& group : ctx.supplementary_groups) {
      if (group == 0U) {
        group = options.squash_gid;
        replaced_zero = true;
      }
    }
    if (replaced_zero) {
      std::sort(ctx.supplementary_groups.begin(), ctx.supplementary_groups.end());
      ctx.supplementary_groups.erase(
          std::unique(ctx.supplementary_groups.begin(), ctx.supplementary_groups.end()),
          ctx.supplementary_groups.end());
    }
  }
  return {};
}

Error resolve_caller_context(const RawFuseContext* raw_ctx,
                             GetGroupsFn get_groups, void* user_data,
                             const MountOptions& options, CallerContext& out) {
  out = CallerContext{kInvalidUnixId, kInvalidUnixId, -1, 0, {}};
  if (raw_ctx == nullptr) return {EIO};
  if (raw_ctx->uid == kInvalidUnixId || raw_ctx->gid == kInvalidUnixId) return {EACCES};
  if (const Error err = validate_mount_options(options); err) return err;
  if (get_groups == nullptr) return {EIO};

  std::array<std::uint32_t, 32> stack_buf{};
  int count = get_groups(user_data, static_cast<int>(stack_buf.size()), stack_buf.data());
  if (count < 0) {
    const int err = (count == std::numeric_limits<int>::min()) ? EIO : -count;
    return {err > 0 ? err : EIO};
  }

  std::vector<std::uint32_t> groups;
  if (count <= static_cast<int>(stack_buf.size())) {
    groups.assign(stack_buf.begin(), stack_buf.begin() + count);
  } else {
    for (int attempt = 0; attempt < kMaxGetGroupsAttempts; ++attempt) {
      if (count > kMaxSupplementaryGroups) return {E2BIG};
      groups.resize(static_cast<std::size_t>(count));
      const int actual = get_groups(user_data, count, groups.data());
      if (actual < 0) {
        const int err = (actual == std::numeric_limits<int>::min()) ? EIO : -actual;
        return {err > 0 ? err : EIO};
      }
      if (actual <= count) {
        groups.resize(static_cast<std::size_t>(actual));
        break;
      }
      count = actual;
      if (attempt + 1 == kMaxGetGroupsAttempts) return {EAGAIN};
    }
  }

  std::sort(groups.begin(), groups.end());
  groups.erase(std::unique(groups.begin(), groups.end()), groups.end());
  for (const std::uint32_t gid : groups) {
    if (gid == kInvalidUnixId) return {EACCES};
  }

  CallerContext candidate{raw_ctx->uid, raw_ctx->gid, raw_ctx->pid, raw_ctx->umask,
                          std::move(groups)};
  if (const Error err = apply_mount_security_policy(options, candidate); err) return err;
  out = std::move(candidate);
  return {};
}

void handle_access_request(Request request) noexcept {
  request.reply_error(access_default_errno());
}

struct timespec& stat_atime(struct stat& st) noexcept {
#if (defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
     defined(__OpenBSD__) || defined(__DragonFly__)) && \
    (!defined(_POSIX_C_SOURCE) || defined(_DARWIN_C_SOURCE))
  return st.st_atimespec;
#else
  return st.st_atim;
#endif
}
const struct timespec& stat_atime(const struct stat& st) noexcept {
  return stat_atime(const_cast<struct stat&>(st));
}

struct timespec& stat_mtime(struct stat& st) noexcept {
#if (defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
     defined(__OpenBSD__) || defined(__DragonFly__)) && \
    (!defined(_POSIX_C_SOURCE) || defined(_DARWIN_C_SOURCE))
  return st.st_mtimespec;
#else
  return st.st_mtim;
#endif
}
const struct timespec& stat_mtime(const struct stat& st) noexcept {
  return stat_mtime(const_cast<struct stat&>(st));
}

struct timespec& stat_ctime(struct stat& st) noexcept {
#if (defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
     defined(__OpenBSD__) || defined(__DragonFly__)) && \
    (!defined(_POSIX_C_SOURCE) || defined(_DARWIN_C_SOURCE))
  return st.st_ctimespec;
#else
  return st.st_ctim;
#endif
}
const struct timespec& stat_ctime(const struct stat& st) noexcept {
  return stat_ctime(const_cast<struct stat&>(st));
}

Error ns_to_timespec(std::int64_t ns, struct timespec& out) noexcept {
  std::int64_t sec = ns / kNsPerSec;
  std::int64_t rem = ns % kNsPerSec;
  if (rem < 0) {
    --sec;
    rem += kNsPerSec;
  }
  if constexpr (sizeof(time_t) < sizeof(std::int64_t)) {
    if (sec < static_cast<std::int64_t>(std::numeric_limits<time_t>::min()) ||
        sec > static_cast<std::int64_t>(std::numeric_limits<time_t>::max())) {
      return {EOVERFLOW};
    }
  }
  out.tv_sec = static_cast<time_t>(sec);
  out.tv_nsec = static_cast<decltype(out.tv_nsec)>(rem);
  return {};
}

Error timespec_to_ns(const struct timespec& ts, std::int64_t& out_ns) noexcept {
  if (ts.tv_nsec < 0 || ts.tv_nsec >= kNsPerSec) return {EINVAL};
  if constexpr (sizeof(ts.tv_sec) > sizeof(std::int64_t)) {
    if (ts.tv_sec < std::numeric_limits<std::int64_t>::min() ||
        ts.tv_sec > std::numeric_limits<std::int64_t>::max()) {
      return {EOVERFLOW};
    }
  }
  const auto sec = static_cast<std::int64_t>(ts.tv_sec);
  const auto nsec = static_cast<std::int64_t>(ts.tv_nsec);
  constexpr std::int64_t kMaxSec = 9223372036LL;
  constexpr std::int64_t kMaxRem = 854775807LL;
  constexpr std::int64_t kMinSec = -9223372037LL;
  constexpr std::int64_t kMinRem = 145224192LL;

  if (sec >= 0) {
    if (sec > kMaxSec || (sec == kMaxSec && nsec > kMaxRem)) return {EOVERFLOW};
    out_ns = sec * kNsPerSec + nsec;
    return {};
  }
  if (sec < kMinSec || (sec == kMinSec && nsec < kMinRem)) return {EOVERFLOW};
  out_ns = (sec == kMinSec) ? ((sec + 1) * kNsPerSec + (nsec - kNsPerSec))
                            : (sec * kNsPerSec + nsec);
  return {};
}

Error fill_stat_from_inode(const Inode& inode, struct stat& out) noexcept {
  out = {};
  if constexpr (std::numeric_limits<std::uint64_t>::max() >
                static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
    if (inode.size > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
      return {EOVERFLOW};
    }
  }
  if constexpr (std::numeric_limits<std::uint32_t>::max() >
                static_cast<std::uint64_t>(std::numeric_limits<nlink_t>::max())) {
    if (inode.links > static_cast<std::uint64_t>(std::numeric_limits<nlink_t>::max())) {
      return {EOVERFLOW};
    }
  }
  if constexpr (std::numeric_limits<std::uint32_t>::max() >
                static_cast<std::uint64_t>(std::numeric_limits<mode_t>::max())) {
    if (inode.mode > static_cast<std::uint32_t>(std::numeric_limits<mode_t>::max())) {
      return {EOVERFLOW};
    }
  }
  if constexpr (std::numeric_limits<std::uint64_t>::max() >
                static_cast<std::uint64_t>(std::numeric_limits<dev_t>::max())) {
    if (inode.device > static_cast<std::uint64_t>(std::numeric_limits<dev_t>::max())) {
      return {EOVERFLOW};
    }
  }
  out.st_ino = static_cast<ino_t>(inode.number);
  out.st_mode = static_cast<mode_t>(inode.mode);
  out.st_nlink = static_cast<nlink_t>(inode.links);
  out.st_uid = static_cast<uid_t>(inode.uid);
  out.st_gid = static_cast<gid_t>(inode.gid);
  out.st_size = static_cast<off_t>(inode.size);
  out.st_blksize = 4096;
  out.st_blocks = static_cast<blkcnt_t>((inode.size + 511ULL) / 512ULL);
  out.st_rdev = static_cast<dev_t>(inode.device);
  if (const Error err = ns_to_timespec(inode.atime_ns, stat_atime(out)); err) return err;
  if (const Error err = ns_to_timespec(inode.mtime_ns, stat_mtime(out)); err) return err;
  if (const Error err = ns_to_timespec(inode.ctime_ns, stat_ctime(out)); err) return err;
  return {};
}

Error populate_setattr_from_stat(const struct stat& attributes, int to_set,
                                 SetattrMask mask,
                                 const struct timespec* now_override,
                                 ModelSetattr& out) noexcept {
  if ((to_set & mask.size) != 0 && attributes.st_size < 0) return {EINVAL};
  ModelSetattr changes{};
  if ((to_set & mask.mode) != 0) {
    changes.fields |= ModelSetattr::mode;
    changes.values.mode = static_cast<std::uint32_t>(attributes.st_mode);
  }
  if ((to_set & mask.uid) != 0) {
    changes.fields |= ModelSetattr::uid;
    changes.values.uid = static_cast<std::uint32_t>(attributes.st_uid);
  }
  if ((to_set & mask.gid) != 0) {
    changes.fields |= ModelSetattr::gid;
    changes.values.gid = static_cast<std::uint32_t>(attributes.st_gid);
  }
  if ((to_set & mask.size) != 0) {
    changes.fields |= ModelSetattr::size;
    changes.values.size = static_cast<std::uint64_t>(attributes.st_size);
  }

  struct timespec realtime_now{};
  bool have_realtime_now = false;
  auto resolve_now = [&](struct timespec& ts_out) noexcept -> Error {
    if (now_override != nullptr) {
      ts_out = *now_override;
      return {};
    }
    if (!have_realtime_now) {
      if (::clock_gettime(CLOCK_REALTIME, &realtime_now) != 0) {
        return {errno == 0 ? EIO : errno};
      }
      have_realtime_now = true;
    }
    ts_out = realtime_now;
    return {};
  };

  if ((to_set & (mask.atime | mask.atime_now)) != 0) {
    changes.fields |= ModelSetattr::atime;
    struct timespec ts{};
    if ((to_set & mask.atime_now) != 0) {
      if (const Error err = resolve_now(ts); err) return err;
    } else {
      ts = stat_atime(attributes);
    }
    if (const Error err = timespec_to_ns(ts, changes.values.atime_ns); err) return err;
  }

  if ((to_set & (mask.mtime | mask.mtime_now)) != 0) {
    changes.fields |= ModelSetattr::mtime;
    struct timespec ts{};
    if ((to_set & mask.mtime_now) != 0) {
      if (const Error err = resolve_now(ts); err) return err;
    } else {
      ts = stat_mtime(attributes);
    }
    if (const Error err = timespec_to_ns(ts, changes.values.mtime_ns); err) return err;
  }

  out = changes;
  return {};
}

namespace {

#if HFS_HAS_LIBFUSE3

platform::cluster::CallerIdentity to_caller_id(const CallerContext& c) {
  return {c.uid, c.gid, c.supplementary_groups};
}

class FuseReply final : public ReplySink {
 public:
  FuseReply(struct fuse_session* session, fuse_req_t request,
            const struct fuse_file_info* file_info, bool readlink = false,
            bool invalidate_entry_inode = false) noexcept
      : session_(session),
        request_(request),
        readlink_(readlink),
        invalidate_entry_inode_(invalidate_entry_inode) {
    if (file_info != nullptr) file_info_ = *file_info;
  }

  void set_cache_ttl(double attr_s, double entry_s) noexcept override {
    attr_ttl_ = attr_s > 0.0 ? attr_s : 0.0;
    entry_ttl_ = entry_s > 0.0 ? entry_s : 0.0;
  }

  void error(int number) noexcept override {
    (void)::fuse_reply_err(request_, number > 0 ? number : EIO);
  }

  void entry(const Inode& inode) noexcept override {
    struct fuse_entry_param entry{};
    entry.ino = static_cast<fuse_ino_t>(inode.number);
    entry.generation = inode.generation;
    if (const Error err = fill_stat_from_inode(inode, entry.attr); err) {
      (void)::fuse_reply_err(request_, err.number);
      return;
    }
    entry.attr_timeout = attr_ttl_;
    entry.entry_timeout = entry_ttl_;
    if (invalidate_entry_inode_ && session_ != nullptr) {
      (void)::fuse_lowlevel_notify_inval_inode(
          session_, static_cast<fuse_ino_t>(inode.number), -1, 0);
    }
    (void)::fuse_reply_entry(request_, &entry);
  }

  void attributes(const Inode& inode) noexcept override {
    struct stat attrs{};
    if (const Error err = fill_stat_from_inode(inode, attrs); err) {
      (void)::fuse_reply_err(request_, err.number);
      return;
    }
    (void)::fuse_reply_attr(request_, &attrs, attr_ttl_);
  }

  void opened(const OpenReply& reply) noexcept override {
    file_info_.fh = reply.handle;
    file_info_.direct_io = reply.direct_io ? 1U : 0U;
    file_info_.keep_cache = reply.keep_cache ? 1U : 0U;
    (void)::fuse_reply_open(request_, &file_info_);
  }

  void created(const Inode& inode, const OpenReply& reply) noexcept override {
    struct fuse_entry_param entry{};
    entry.ino = static_cast<fuse_ino_t>(inode.number);
    entry.generation = inode.generation;
    if (const Error err = fill_stat_from_inode(inode, entry.attr); err) {
      (void)::fuse_reply_err(request_, err.number);
      return;
    }
    entry.attr_timeout = attr_ttl_;
    entry.entry_timeout = entry_ttl_;
    file_info_.fh = reply.handle;
    file_info_.direct_io = reply.direct_io ? 1U : 0U;
    file_info_.keep_cache = reply.keep_cache ? 1U : 0U;
    (void)::fuse_reply_create(request_, &entry, &file_info_);
  }

  void data(std::span<const std::byte> bytes) noexcept override {
    if (readlink_) {
      if (bytes.empty()) { (void)::fuse_reply_readlink(request_, ""); return; }
      if (std::memchr(bytes.data(), '\0', bytes.size()) != nullptr) {
        (void)::fuse_reply_err(request_, EIO);
        return;
      }
      try {
        std::string target(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        (void)::fuse_reply_readlink(request_, target.c_str());
      } catch (const std::bad_alloc&) {
        (void)::fuse_reply_err(request_, ENOMEM);
      }
      return;
    }
    (void)::fuse_reply_buf(
        request_, bytes.empty() ? "" : reinterpret_cast<const char*>(bytes.data()),
        bytes.size());
  }

  void written(std::size_t count) noexcept override {
    (void)::fuse_reply_write(request_, count);
  }
  void copied(std::size_t count) noexcept override {
    (void)::fuse_reply_write(request_, count);
  }
  void empty() noexcept override { (void)::fuse_reply_err(request_, 0); }

  void directory(const ModelDirectory& value, std::uint64_t offset,
                 std::size_t maximum) noexcept override {
    const std::size_t begin = offset == 0 ? 0 : static_cast<std::uint32_t>(offset);
    ModelDirectoryPage page{value.parent, value.generation, {}, begin, 0, false};
    if (begin < value.entries.size()) {
      page.entries.assign(value.entries.begin() + static_cast<std::ptrdiff_t>(begin),
                          value.entries.end());
    }
    (void)directory_page(page, maximum, false);
  }

  std::size_t directory_page(const ModelDirectoryPage& page,
                             std::size_t maximum, bool plus) noexcept override {
    std::vector<char> buffer;
    std::size_t used = 0;
    std::size_t added = 0;
    try {
      const std::size_t cap = std::min<std::size_t>(maximum, 1024U * 1024U);
      if (cap > 0 && !page.entries.empty()) buffer.resize(cap);
      for (std::size_t i = 0; i < page.entries.size() && used < cap; ++i) {
        off_t next = 0;
        if (page.entries[i].next_offset != 0) {
          next = static_cast<off_t>(page.entries[i].next_offset);
        } else {
          if (page.start_index + i >= 0xfffffffeULL) break;
          next = static_cast<off_t>(
              encode_page_offset(page.generation, page.start_index + i + 1));
        }
        std::size_t needed = 0;
        if (plus) {
          struct fuse_entry_param e{};
          e.ino = static_cast<fuse_ino_t>(page.entries[i].inode.number);
          e.generation = page.entries[i].inode.generation;
          if (const Error err = fill_stat_from_inode(page.entries[i].inode, e.attr); err) {
            (void)::fuse_reply_err(request_, err.number);
            return 0;
          }
          e.attr_timeout = attr_ttl_;
          e.entry_timeout = entry_ttl_;
          needed = ::fuse_add_direntry_plus(
              request_, buffer.data() + used, cap - used,
              page.entries[i].name.c_str(), &e, next);
        } else {
          struct stat attrs{};
          if (const Error err = fill_stat_from_inode(page.entries[i].inode, attrs); err) {
            (void)::fuse_reply_err(request_, err.number);
            return 0;
          }
          needed = ::fuse_add_direntry(
              request_, buffer.data() + used, cap - used,
              page.entries[i].name.c_str(), &attrs, next);
        }
        if (needed > cap - used) break;
        used += needed;
        ++added;
      }
    } catch (const std::bad_alloc&) {
      (void)::fuse_reply_err(request_, ENOMEM);
      return 0;
    }
    (void)::fuse_reply_buf(request_, used == 0 ? "" : buffer.data(), used);
    return added;
  }

  void statfs(const ModelStatfs& value) noexcept override {
    struct statvfs output{};
    output.f_bsize = output.f_frsize = value.block_size;
    output.f_blocks = value.blocks;
    output.f_bfree = value.free_blocks;
    output.f_bavail = value.available_blocks;
    output.f_files = value.files;
    output.f_ffree = output.f_favail = value.free_files;
    output.f_namemax = value.name_max;
    (void)::fuse_reply_statfs(request_, &output);
  }

  void size(std::size_t value) noexcept override {
    (void)::fuse_reply_xattr(request_, value);
  }

  void locked(const ModelLock& value) noexcept override {
    struct flock output{};
    output.l_type = value.type;
    output.l_whence = SEEK_SET;
    output.l_start = static_cast<off_t>(value.start);
    output.l_len = static_cast<off_t>(value.length);
    output.l_pid = value.pid;
    (void)::fuse_reply_lock(request_, &output);
  }

  void seeked(std::uint64_t value) noexcept override {
    if (value > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
      (void)::fuse_reply_err(request_, EOVERFLOW);
    } else {
      (void)::fuse_reply_lseek(request_, static_cast<off_t>(value));
    }
  }

 private:
  struct fuse_session* session_{};
  fuse_req_t request_{};
  struct fuse_file_info file_info_{};
  bool readlink_{};
  bool invalidate_entry_inode_{};
  double attr_ttl_{0.0};
  double entry_ttl_{0.0};
};

class LibfuseSession final : public LowLevelSession {
 public:
  explicit LibfuseSession(MountOptions options) : options_(options) {}

  Error create(Dispatcher& dispatcher, std::string_view source) override {
    if (session_ != nullptr) return {EBUSY};
    if (::fuse_version() < 300) return {ENOSYS};

    std::string mount_opts;
    if (const Error err = build_fuse_mount_options(source, options_, mount_opts); err) {
      return err;
    }

    dispatcher_ = &dispatcher;
    operations_ = {};
    operations_.init = &init_callback;
    operations_.forget = &forget_callback;
    operations_.forget_multi = &forget_multi_callback;
    operations_.lookup = &lookup_callback; operations_.getattr = &getattr_callback;
    operations_.setattr = &setattr_callback; operations_.readlink = &readlink_callback;
    operations_.mknod = &mknod_callback; operations_.mkdir = &mkdir_callback;
    operations_.unlink = &unlink_callback; operations_.rmdir = &rmdir_callback;
    operations_.symlink = &symlink_callback; operations_.rename = &rename_callback;
    operations_.link = &link_callback; operations_.open = &open_callback;
    operations_.read = &read_callback; operations_.write = &write_callback;
    operations_.write_buf = &write_buf_callback; operations_.flush = &flush_callback;
    operations_.release = &release_callback; operations_.fsync = &fsync_callback;
    operations_.opendir = &opendir_callback; operations_.readdir = &readdir_callback;
    operations_.readdirplus = &readdirplus_callback;
    operations_.releasedir = &releasedir_callback;
    operations_.fsyncdir = &fsyncdir_callback; operations_.statfs = &statfs_callback;
    operations_.setxattr = &setxattr_callback; operations_.getxattr = &getxattr_callback;
    operations_.listxattr = &listxattr_callback;
    operations_.removexattr = &removexattr_callback;
    operations_.access = &access_callback; operations_.create = &create_callback;
    operations_.getlk = &getlk_callback; operations_.setlk = &setlk_callback;
    operations_.ioctl = &ioctl_callback; operations_.fallocate = &fallocate_callback;
    operations_.lseek = &lseek_callback;
    operations_.copy_file_range = &copy_file_range_callback;

    std::array<char, 10> program{'h', 'a', 'r', 'n', 'e', 's', 's', 'f', 's', '\0'};
    std::array<char, 3> option{'-', 'o', '\0'};
    char* arguments[] = {program.data(), option.data(), mount_opts.data()};
    struct fuse_args fuse_arguments{3, arguments, 0};
    session_ = ::fuse_session_new(&fuse_arguments, &operations_, sizeof(operations_), this);
    ::fuse_opt_free_args(&fuse_arguments);
    if (session_ == nullptr) {
      dispatcher_ = nullptr;
      return {EINVAL};
    }
    dispatcher_->set_invalidation_callback(
        [this](std::uint64_t ino, std::uint64_t parent, std::string_view name) {
          if (session_ == nullptr || !mounted_.load(std::memory_order_acquire)) return;
          if (parent != 0 && !name.empty()) {
            (void)::fuse_lowlevel_notify_inval_entry(
                session_, static_cast<fuse_ino_t>(parent), name.data(), name.size());
          } else if (ino != 0) {
            (void)::fuse_lowlevel_notify_inval_inode(
                session_, static_cast<fuse_ino_t>(ino), -1, 0);
          }
        });
    return {};
  }

  Error mount(std::string_view mountpoint) override {
    if (session_ == nullptr || mountpoint.empty() ||
        mountpoint.find('\0') != std::string_view::npos) {
      return {EINVAL};
    }
    const std::string path(mountpoint);
    if (::fuse_session_mount(session_, path.c_str()) != 0) {
      return {errno == 0 ? EIO : errno};
    }
    mounted_.store(true, std::memory_order_release);
    return {};
  }

  Error loop() override {
    if (session_ == nullptr || !mounted_.load(std::memory_order_acquire)) return {EINVAL};
    const auto policy = dispatcher_ ? dispatcher_->loop_policy() : MountLoopPolicy{};
    unsigned max_threads = std::max(1U, policy.max_threads);
    if (dispatcher_ && dispatcher_->metrics_and_budget() != nullptr) {
      const std::size_t limit =
          dispatcher_->metrics_and_budget()->memory_budget().limit_bytes();
      if (limit > 0) {
        const std::size_t budget_mb = limit / (1024ULL * 1024ULL);
        if (budget_mb == 0) {
          max_threads = 1U;
        } else if (budget_mb < max_threads) {
          max_threads = static_cast<unsigned>(budget_mb);
        }
      }
    }
    const unsigned idle_threads = std::min(policy.max_idle_threads, max_threads);
#if defined(FUSE_VERSION) && FUSE_VERSION >= FUSE_MAKE_VERSION(3, 12)
    struct fuse_loop_cfg* cfg = ::fuse_loop_cfg_create();
    if (cfg == nullptr) return {ENOMEM};
    ::fuse_loop_cfg_set_clone_fd(cfg, 1);
    ::fuse_loop_cfg_set_max_threads(cfg, max_threads);
    ::fuse_loop_cfg_set_idle_threads(cfg, idle_threads);
    const int result = ::fuse_session_loop_mt(session_, cfg);
    ::fuse_loop_cfg_destroy(cfg);
#else
    struct fuse_loop_config cfg{};
    cfg.clone_fd = 1;
    cfg.max_idle_threads = idle_threads;
    const int result = ::fuse_session_loop_mt(session_, &cfg);
#endif
    if (result == 0) return {};
    if (result == std::numeric_limits<int>::min()) return {EIO};
    return {result < 0 ? -result : EIO};
  }

  void request_exit() noexcept override {
    if (session_ != nullptr) ::fuse_session_exit(session_);
  }

  void unmount() noexcept override {
    if (session_ != nullptr && mounted_.exchange(false, std::memory_order_acq_rel)) {
      ::fuse_session_unmount(session_);
    }
  }

  void destroy() noexcept override {
    if (dispatcher_ != nullptr) dispatcher_->set_invalidation_callback({});
    if (session_ != nullptr) ::fuse_session_destroy(session_);
    session_ = nullptr;
    dispatcher_ = nullptr;
    mounted_.store(false, std::memory_order_release);
  }

  ~LibfuseSession() override {
    unmount();
    destroy();
  }

 private:
  static LibfuseSession* from(fuse_req_t request) noexcept {
    return static_cast<LibfuseSession*>(::fuse_req_userdata(request));
  }

  static int libfuse_get_groups(void* user_data, int size, std::uint32_t* list) noexcept {
    static_assert(sizeof(gid_t) == sizeof(std::uint32_t),
                  "gid_t must be 32-bit for fuse_req_getgroups");
    return ::fuse_req_getgroups(static_cast<fuse_req_t>(user_data), size,
                                reinterpret_cast<gid_t*>(list));
  }

  static Request make_request(LibfuseSession& self, fuse_req_t fuse_request,
                              const struct fuse_file_info* info = nullptr,
                              bool readlink = false,
                              bool invalidate_entry_inode = false) {
    return Request(self.next_request_.fetch_add(1, std::memory_order_relaxed),
                   std::make_unique<FuseReply>(self.session_, fuse_request, info,
                                               readlink, invalidate_entry_inode));
  }

  static bool authorize_request(LibfuseSession& self, fuse_req_t req,
                                Request& owned, CallerContext& caller) {
    const struct fuse_ctx* fctx = ::fuse_req_ctx(req);
    RawFuseContext raw{};
    const RawFuseContext* raw_ptr = nullptr;
    if (fctx != nullptr) {
      raw = {static_cast<std::uint32_t>(fctx->uid),
             static_cast<std::uint32_t>(fctx->gid),
             static_cast<std::int32_t>(fctx->pid),
             static_cast<std::uint32_t>(fctx->umask)};
      raw_ptr = &raw;
    }
    const Error err = resolve_caller_context(raw_ptr, &libfuse_get_groups, req,
                                             self.options_, caller);
    if (err) {
      owned.reply_error(err.number);
      return false;
    }
    return true;
  }

  template <class Fn>
  static void run_authorized(fuse_req_t req, const struct fuse_file_info* info,
                             bool need_dispatcher, Fn&& fn,
                             bool readlink = false,
                             bool invalidate_inode = false) {
    auto* self = from(req);
    if (self == nullptr || (need_dispatcher && self->dispatcher_ == nullptr)) {
      (void)::fuse_reply_err(req, EIO);
      return;
    }
    auto owned = make_request(*self, req, info, readlink, invalidate_inode);
    CallerContext caller{};
    if (!authorize_request(*self, req, owned, caller)) return;
    fn(*self, std::move(owned), caller);
  }

  template <class Fn>
  static void run_with_ctx(fuse_req_t req, const struct fuse_file_info* info,
                           bool need_dispatcher, Fn&& fn) {
    auto* self = from(req);
    if (self == nullptr || (need_dispatcher && self->dispatcher_ == nullptr)) {
      (void)::fuse_reply_err(req, EIO);
      return;
    }
    auto owned = make_request(*self, req, info);
    if (::fuse_req_ctx(req) == nullptr) {
      owned.reply_error(EIO);
      return;
    }
    if (info == nullptr) {
      owned.reply_error(EINVAL);
      return;
    }
    fn(*self, std::move(owned));
  }

  static void init_callback(void* userdata, struct fuse_conn_info* conn) {
    auto* self = static_cast<LibfuseSession*>(userdata);
    if (conn == nullptr) return;
    unsigned wanted = FUSE_CAP_ASYNC_READ | FUSE_CAP_PARALLEL_DIROPS | FUSE_CAP_POSIX_ACL;
#ifdef FUSE_CAP_SPLICE_WRITE
    wanted |= FUSE_CAP_SPLICE_WRITE;
#endif
#ifdef FUSE_CAP_SPLICE_MOVE
    wanted |= FUSE_CAP_SPLICE_MOVE;
#endif
    conn->want |= (conn->capable & wanted);
    conn->want &= ~FUSE_CAP_WRITEBACK_CACHE;
    conn->max_pages = 256;
    conn->max_write = 1024U * 1024U;
    conn->max_readahead = 4U * 1024U * 1024U;
    if (self != nullptr && self->dispatcher_ != nullptr) {
      const auto p = self->dispatcher_->loop_policy();
      conn->max_background = p.max_background;
      conn->congestion_threshold = p.congestion_threshold;
    }
  }
  static void forget_callback(fuse_req_t req, fuse_ino_t ino, std::uint64_t nlookup) {
    if (auto* self = from(req); self && self->dispatcher_) self->dispatcher_->forget(ino, nlookup);
    (void)::fuse_reply_none(req);
  }
  static void forget_multi_callback(fuse_req_t req, std::size_t count,
                                    struct fuse_forget_data* forgets) {
    if (auto* self = from(req); self && self->dispatcher_ && forgets) {
      for (std::size_t i = 0; i < count; ++i) self->dispatcher_->forget(forgets[i].ino, forgets[i].nlookup);
    }
    (void)::fuse_reply_none(req);
  }
  static void lookup_callback(fuse_req_t req, fuse_ino_t parent, const char* name) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->lookup(std::move(owned), parent, name, to_caller_id(c));
    });
  }
  static void getattr_callback(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      s.dispatcher_->getattr(std::move(owned), ino, to_caller_id(c));
    });
  }
  static void setattr_callback(fuse_req_t req, fuse_ino_t ino, struct stat* attr,
                               int to_set, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (attr == nullptr) { owned.reply_error(EINVAL); return; }
      constexpr SetattrMask kMask{FUSE_SET_ATTR_MODE, FUSE_SET_ATTR_UID,
          FUSE_SET_ATTR_GID, FUSE_SET_ATTR_SIZE, FUSE_SET_ATTR_ATIME,
          FUSE_SET_ATTR_MTIME, FUSE_SET_ATTR_ATIME_NOW, FUSE_SET_ATTR_MTIME_NOW};
      ModelSetattr changes{};
      if (const Error err = populate_setattr_from_stat(*attr, to_set, kMask, nullptr, changes); err) {
        owned.reply_error(err.number);
        return;
      }
      s.dispatcher_->setattr(std::move(owned), ino, changes,
                             info == nullptr ? 0 : info->fh, to_caller_id(c));
    });
  }
  static void readlink_callback(fuse_req_t req, fuse_ino_t ino) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      s.dispatcher_->readlink(std::move(owned), ino);
    }, true);
  }
  static void mknod_callback(fuse_req_t req, fuse_ino_t parent, const char* name,
                             mode_t mode, dev_t device) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->make_node(std::move(owned), parent, name,
          static_cast<std::uint32_t>(mode), static_cast<std::uint64_t>(device),
          {}, to_caller_id(c));
    });
  }
  static void mkdir_callback(fuse_req_t req, fuse_ino_t parent, const char* name, mode_t mode) {
    mknod_callback(req, parent, name, static_cast<mode_t>(S_IFDIR | mode), 0);
  }
  static void symlink_callback(fuse_req_t req, const char* target, fuse_ino_t parent,
                               const char* name) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr || target == nullptr) { owned.reply_error(EINVAL); return; }
      const auto* bytes = reinterpret_cast<const std::byte*>(target);
      s.dispatcher_->make_node(std::move(owned), parent, name, S_IFLNK | 0777U, 0,
          std::span<const std::byte>(bytes, std::strlen(target)), to_caller_id(c));
    });
  }
  static void link_callback(fuse_req_t req, fuse_ino_t ino, fuse_ino_t parent, const char* name) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->link(std::move(owned), ino, parent, name, to_caller_id(c));
    }, false, true);
  }
  static void unlink_callback(fuse_req_t req, fuse_ino_t parent, const char* name) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->unlink(std::move(owned), parent, name, to_caller_id(c));
    });
  }
  static void rmdir_callback(fuse_req_t req, fuse_ino_t parent, const char* name) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->rmdir(std::move(owned), parent, name, to_caller_id(c));
    });
  }
  static void rename_callback(fuse_req_t req, fuse_ino_t parent, const char* name,
                              fuse_ino_t new_parent, const char* new_name, unsigned int flags) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr || new_name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->rename(std::move(owned), parent, name, new_parent, new_name,
                            flags, to_caller_id(c));
    });
  }
  static void open_callback(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (info == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->open(std::move(owned), ino, info->flags, to_caller_id(c));
    });
  }
  static void create_callback(fuse_req_t req, fuse_ino_t parent, const char* name,
                              mode_t mode, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (info == nullptr || name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->create(std::move(owned), parent, name,
          static_cast<std::uint32_t>(mode), info->flags, to_caller_id(c));
    });
  }
  static void read_callback(fuse_req_t req, fuse_ino_t ino, std::size_t size,
                            off_t off, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      if (info == nullptr || off < 0) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->read(std::move(owned), ino, info->fh, static_cast<std::uint64_t>(off), size);
    });
  }
  static void write_callback(fuse_req_t req, fuse_ino_t ino, const char* data,
                             std::size_t size, off_t off, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      if (info == nullptr || off < 0 || (data == nullptr && size != 0)) {
        owned.reply_error(EINVAL); return;
      }
      s.dispatcher_->write(std::move(owned), ino, info->fh, static_cast<std::uint64_t>(off),
          std::span<const std::byte>(reinterpret_cast<const std::byte*>(data), size));
    });
  }
  static void write_buf_callback(fuse_req_t req, fuse_ino_t ino, struct fuse_bufvec* bufv,
                                 off_t off, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      if (info == nullptr || bufv == nullptr || off < 0) { owned.reply_error(EINVAL); return; }
      if (bufv->count == 1 && (bufv->buf[0].flags & FUSE_BUF_IS_FD) == 0) {
        const std::span<const std::byte> span(
            static_cast<const std::byte*>(bufv->buf[0].mem), bufv->buf[0].size);
        s.dispatcher_->write_buf(std::move(owned), ino, info->fh,
                                 static_cast<std::uint64_t>(off), std::span{&span, 1});
        return;
      }
      const std::size_t total = ::fuse_buf_size(bufv);
      auto* mb = s.dispatcher_->metrics_and_budget();
      if (mb != nullptr && !mb->memory_budget().try_reserve_bytes(total).ok()) {
        owned.reply_error(EAGAIN);
        return;
      }
      struct ReleaseGuard {
        platform::ports::MemoryBudgetPort* budget{nullptr};
        std::size_t bytes{0};
        ~ReleaseGuard() {
          if (budget != nullptr && bytes > 0) budget->release_bytes(bytes);
        }
      } guard{mb != nullptr ? &mb->memory_budget() : nullptr, total};
      try {
        std::vector<std::byte> staging(total);
        struct fuse_bufvec dst{};
        dst.count = 1;
        dst.buf[0].size = total;
        dst.buf[0].mem = staging.data();
        dst.buf[0].fd = -1;
        const ssize_t copied = ::fuse_buf_copy(&dst, bufv, static_cast<fuse_buf_copy_flags>(0));
        if (copied < 0) {
          owned.reply_error(static_cast<int>(-copied));
          return;
        }
        const std::span<const std::byte> span(staging.data(), static_cast<std::size_t>(copied));
        s.dispatcher_->write_buf_prereserved(
            std::move(owned), ino, info->fh, static_cast<std::uint64_t>(off),
            std::span{&span, 1});
      } catch (const std::bad_alloc&) {
        owned.reply_error(ENOMEM);
      }
    });
  }
  static void release_callback(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info* info) {
    run_with_ctx(req, info, true, [&](LibfuseSession& s, Request owned) {
      s.dispatcher_->release(std::move(owned), ino, info->fh);
    });
  }
  static void flush_callback(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info* info) {
    run_with_ctx(req, info, true, [&](LibfuseSession& s, Request owned) {
      s.dispatcher_->flush(std::move(owned), ino, info->fh, false);
    });
  }
  static void fsync_callback(fuse_req_t req, fuse_ino_t ino, int data_only,
                             struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      if (info == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->flush(std::move(owned), ino, info->fh, data_only != 0);
    });
  }
  static void opendir_callback(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (info == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->opendir(std::move(owned), ino, to_caller_id(c));
    });
  }
  static void readdir_callback(fuse_req_t req, fuse_ino_t ino, std::size_t size,
                               off_t off, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (info == nullptr || off < 0) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->readdir(std::move(owned), ino, static_cast<std::uint64_t>(off),
                             size, info->fh, to_caller_id(c));
    });
  }
  static void readdirplus_callback(fuse_req_t req, fuse_ino_t ino, std::size_t size,
                                   off_t off, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (info == nullptr || off < 0) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->readdirplus(std::move(owned), ino, static_cast<std::uint64_t>(off),
                                 size, info->fh, to_caller_id(c));
    });
  }
  static void releasedir_callback(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info* info) {
    run_with_ctx(req, info, true, [&](LibfuseSession& s, Request owned) {
      s.dispatcher_->releasedir(std::move(owned), ino, info->fh);
    });
  }
  static void fsyncdir_callback(fuse_req_t req, fuse_ino_t, int, struct fuse_file_info* info) {
    run_authorized(req, info, false, [&](LibfuseSession&, Request owned, const CallerContext&) {
      if (info == nullptr) { owned.reply_error(EINVAL); return; }
      owned.reply_empty();
    });
  }
  static void statfs_callback(fuse_req_t req, fuse_ino_t) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      s.dispatcher_->statfs(std::move(owned));
    });
  }
  static void setxattr_callback(fuse_req_t req, fuse_ino_t ino, const char* name,
                                const char* value, std::size_t size, int flags) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr || (value == nullptr && size != 0)) {
        owned.reply_error(EINVAL); return;
      }
      s.dispatcher_->setxattr(std::move(owned), ino, name,
          {reinterpret_cast<const std::byte*>(value), size}, flags, to_caller_id(c));
    });
  }
  static void getxattr_callback(fuse_req_t req, fuse_ino_t ino, const char* name, std::size_t size) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->getxattr(std::move(owned), ino, name, size, to_caller_id(c));
    });
  }
  static void listxattr_callback(fuse_req_t req, fuse_ino_t ino, std::size_t size) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      s.dispatcher_->listxattr(std::move(owned), ino, size, to_caller_id(c));
    });
  }
  static void removexattr_callback(fuse_req_t req, fuse_ino_t ino, const char* name) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (name == nullptr) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->removexattr(std::move(owned), ino, name, to_caller_id(c));
    });
  }
  static void access_callback(fuse_req_t req, fuse_ino_t ino, int mask) {
    run_authorized(req, nullptr, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (s.dispatcher_->has_posix_auth()) s.dispatcher_->access(std::move(owned), ino, to_caller_id(c), mask);
      else handle_access_request(std::move(owned));
    });
  }
  static void ioctl_callback(fuse_req_t req, fuse_ino_t dst_ino, unsigned int cmd,
                             void*, struct fuse_file_info* info, unsigned,
                             const void* in_buf, std::size_t in_bufsz, std::size_t) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
#ifdef FICLONE
      if (cmd == FICLONE && in_buf && in_bufsz >= sizeof(std::uint64_t)) {
        std::uint64_t src_ino = 0;
        std::memcpy(&src_ino, in_buf, sizeof(src_ino));
        s.dispatcher_->ficlone(std::move(owned), src_ino, dst_ino, to_caller_id(c));
        return;
      }
#else
      (void)dst_ino; (void)cmd; (void)in_buf; (void)in_bufsz; (void)s; (void)c;
#endif
      owned.reply_error(ENOTTY);
    });
  }
  static void copy_file_range_callback(fuse_req_t req, fuse_ino_t ino_in, off_t off_in,
                                       struct fuse_file_info* fi_in, fuse_ino_t ino_out,
                                       off_t off_out, struct fuse_file_info* fi_out,
                                       std::size_t len, int flags) {
    run_authorized(req, fi_out, true, [&](LibfuseSession& s, Request owned, const CallerContext& c) {
      if (fi_in == nullptr || fi_out == nullptr || off_in < 0 || off_out < 0) {
        owned.reply_error(EINVAL); return;
      }
      s.dispatcher_->copy_file_range(std::move(owned),
          {ino_in, fi_in->fh, static_cast<std::uint64_t>(off_in),
           ino_out, fi_out->fh, static_cast<std::uint64_t>(off_out),
           len, static_cast<std::uint32_t>(flags)}, to_caller_id(c));
    });
  }
  static ModelLock model_lock(const struct flock& lock,
                              const struct fuse_file_info& info) noexcept {
    return {lock.l_type, static_cast<std::uint64_t>(lock.l_start),
            static_cast<std::uint64_t>(lock.l_len), info.lock_owner, lock.l_pid};
  }
  static void getlk_callback(fuse_req_t req, fuse_ino_t ino,
                             struct fuse_file_info* info, struct flock* lock) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      if (info == nullptr || lock == nullptr || lock->l_whence != SEEK_SET ||
          lock->l_start < 0 || lock->l_len < 0) {
        owned.reply_error(EINVAL); return;
      }
      s.dispatcher_->get_lock(std::move(owned), ino, info->fh, model_lock(*lock, *info));
    });
  }
  static void setlk_callback(fuse_req_t req, fuse_ino_t ino,
                             struct fuse_file_info* info, struct flock* lock, int wait) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      if (info == nullptr || lock == nullptr || lock->l_whence != SEEK_SET ||
          lock->l_start < 0 || lock->l_len < 0) {
        owned.reply_error(EINVAL); return;
      }
      s.dispatcher_->set_lock(std::move(owned), ino, info->fh, model_lock(*lock, *info), wait != 0);
    });
  }
  static void fallocate_callback(fuse_req_t req, fuse_ino_t ino, int mode,
                                 off_t off, off_t len, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      if (info == nullptr || off < 0 || len <= 0) { owned.reply_error(EINVAL); return; }
      s.dispatcher_->fallocate(std::move(owned), ino, info->fh, mode,
          static_cast<std::uint64_t>(off), static_cast<std::uint64_t>(len));
    });
  }
  static void lseek_callback(fuse_req_t req, fuse_ino_t ino, off_t off,
                             int whence, struct fuse_file_info* info) {
    run_authorized(req, info, true, [&](LibfuseSession& s, Request owned, const CallerContext&) {
      if (info == nullptr) { owned.reply_error(EINVAL); return; }
      if (off < 0) {
        owned.reply_error(whence == SEEK_DATA || whence == SEEK_HOLE ? ENXIO : EINVAL);
        return;
      }
      s.dispatcher_->seek(std::move(owned), ino, info->fh, static_cast<std::uint64_t>(off), whence);
    });
  }

  MountOptions options_{};
  struct fuse_session* session_{};
  Dispatcher* dispatcher_{};
  struct fuse_lowlevel_ops operations_{};
  std::atomic<bool> mounted_{false};
  std::atomic<std::uint64_t> next_request_{1};
};

#else

class UnsupportedLibfuseSession final : public LowLevelSession {
 public:
  explicit UnsupportedLibfuseSession(MountOptions options) : options_(options) {}

  Error create(Dispatcher&, std::string_view source) override {
    std::string ignored;
    if (const Error err = build_fuse_mount_options(source, options_, ignored); err) return err;
    return {ENOSYS};
  }
  Error mount(std::string_view) override { return {ENOSYS}; }
  Error loop() override { return {ENOSYS}; }
  void request_exit() noexcept override {}
  void unmount() noexcept override {}
  void destroy() noexcept override {}

 private:
  MountOptions options_{};
};

#endif

}  // namespace

std::shared_ptr<LowLevelSession> make_libfuse_session() {
  return make_libfuse_session(MountOptions{});
}

std::shared_ptr<LowLevelSession> make_libfuse_session(const MountOptions& options) {
#if HFS_HAS_LIBFUSE3
  return std::make_shared<LibfuseSession>(options);
#else
  return std::make_shared<UnsupportedLibfuseSession>(options);
#endif
}

struct LowLevelMount::Impl {
  explicit Impl(Dispatcher& value, MountOptions opts,
                std::shared_ptr<LowLevelSession> backend)
      : dispatcher(value), options(opts), session(std::move(backend)) {}

  Dispatcher& dispatcher;
  MountOptions options;
  std::shared_ptr<LowLevelSession> session;
  mutable std::mutex mutex;
  std::thread worker;
  MountState state{MountState::stopped};
  Error last_error{};
};

LowLevelMount::LowLevelMount(Dispatcher& dispatcher,
                             std::shared_ptr<LowLevelSession> session)
    : LowLevelMount(dispatcher, MountOptions{}, std::move(session)) {}

LowLevelMount::LowLevelMount(Dispatcher& dispatcher, const MountOptions& options,
                             std::shared_ptr<LowLevelSession> session)
    : impl_(std::make_unique<Impl>(
          dispatcher, options,
          session ? std::move(session) : make_libfuse_session(options))) {}

LowLevelMount::~LowLevelMount() { (void)stop(); }

Error LowLevelMount::start(std::string_view mountpoint) {
  std::lock_guard lock(impl_->mutex);
  if (impl_->state != MountState::stopped) return {EBUSY};
  std::string ignored_opts;
  if (const Error opt_err =
          build_fuse_mount_options(mountpoint, impl_->options, ignored_opts);
      opt_err) {
    impl_->last_error = opt_err;
    return impl_->last_error;
  }
  impl_->state = MountState::starting;
  impl_->last_error = {};
  Error error{};
  try {
    error = impl_->session->create(impl_->dispatcher, mountpoint);
  } catch (...) {
    error = {EIO};
  }
  if (error) {
    impl_->session->unmount();
    impl_->session->destroy();
    impl_->state = MountState::stopped;
    impl_->last_error = error;
    return error;
  }
  try {
    error = impl_->session->mount(mountpoint);
  } catch (...) {
    error = {EIO};
  }
  if (error) {
    impl_->session->unmount();
    impl_->session->destroy();
    impl_->state = MountState::stopped;
    impl_->last_error = error;
    return error;
  }
  impl_->state = MountState::running;
  try {
    impl_->worker = std::thread([implementation = impl_.get()] {
      Error loop_error{};
      try {
        loop_error = implementation->session->loop();
      } catch (...) {
        loop_error = {EIO};
      }
      std::lock_guard state_lock(implementation->mutex);
      implementation->last_error = loop_error;
      if (implementation->state == MountState::running) {
        implementation->state = MountState::exited;
      }
    });
  } catch (...) {
    impl_->state = MountState::stopping;
    impl_->session->request_exit();
    impl_->session->unmount();
    impl_->session->destroy();
    impl_->state = MountState::stopped;
    impl_->last_error = {EAGAIN};
    return impl_->last_error;
  }
  return {};
}

Error LowLevelMount::stop() noexcept {
  {
    std::lock_guard lock(impl_->mutex);
    if (impl_->state == MountState::stopped) return {};
    if (impl_->state == MountState::stopping) return {EBUSY};
    impl_->state = MountState::stopping;
    impl_->session->request_exit();
    // Unmount wakes a traditional /dev/fuse receive blocked in session_loop;
    // the session object itself remains valid until the loop is joined.
    impl_->session->unmount();
  }
  if (impl_->worker.joinable()) impl_->worker.join();
  std::lock_guard lock(impl_->mutex);
  impl_->session->destroy();
  impl_->state = MountState::stopped;
  return impl_->last_error;
}

MountState LowLevelMount::state() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state;
}

Error LowLevelMount::last_error() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->last_error;
}

}  // namespace harnessfs::client::core
