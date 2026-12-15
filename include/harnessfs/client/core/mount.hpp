#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <sys/stat.h>

#include <harnessfs/client/core/core.hpp>

namespace harnessfs::client::core {

enum class MountState {
  stopped,
  starting,
  running,
  exited,
  stopping,
};

struct UidRange {
  std::uint32_t min_uid{};
  std::uint32_t max_uid{};

  [[nodiscard]] constexpr bool contains(std::uint32_t uid) const noexcept {
    return uid >= min_uid && uid <= max_uid;
  }

  friend constexpr bool operator==(const UidRange&, const UidRange&) = default;
};

struct MountOptions {
  bool allow_other{false};
  std::optional<UidRange> allowed_uid_range{};
  bool root_squash{false};
  std::uint32_t squash_uid{65534};
  std::uint32_t squash_gid{65534};

  friend constexpr bool operator==(const MountOptions&,
                                   const MountOptions&) = default;
};

struct RawFuseContext {
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::int32_t pid{};
  std::uint32_t umask{};
};

struct CallerContext {
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::int32_t pid{};
  std::uint32_t umask{};
  std::vector<std::uint32_t> supplementary_groups{};

  friend bool operator==(const CallerContext&, const CallerContext&) = default;
};

using GetGroupsFn = int (*)(void* user_data, int size,
                            std::uint32_t* list) noexcept;

struct SetattrMask {
  int mode{1 << 0};
  int uid{1 << 1};
  int gid{1 << 2};
  int size{1 << 3};
  int atime{1 << 4};
  int mtime{1 << 5};
  int atime_now{1 << 7};
  int mtime_now{1 << 8};
};

class LowLevelSession {
 public:
  virtual ~LowLevelSession() = default;
  [[nodiscard]] virtual Error create(Dispatcher& dispatcher,
                                     std::string_view source) = 0;
  [[nodiscard]] virtual Error mount(std::string_view mountpoint) = 0;
  [[nodiscard]] virtual Error loop() = 0;
  virtual void request_exit() noexcept = 0;
  virtual void unmount() noexcept = 0;
  virtual void destroy() noexcept = 0;
};

// Mount option validation, CLI flag parsing, and FUSE mount option builder.
// `allow_other` is strictly opt-in (never implied by geteuid() == 0) and
// requires an explicit `allowed_uid_range` (plus `root_squash` if 0 is in range).
// `build_fuse_mount_options` rejects empty `source` and `'\0'`, `','`, `'\\'`,
// `'\n'`, and `'\r'` so libfuse3's `fuse_opt_parse` cannot unescape or split
// options to drop `default_permissions`.
[[nodiscard]] Error validate_mount_options(const MountOptions& options) noexcept;
[[nodiscard]] Error parse_uid_range(std::string_view text,
                                    UidRange& out) noexcept;
[[nodiscard]] Error parse_mount_options(std::span<const std::string_view> args,
                                        MountOptions& out) noexcept;
[[nodiscard]] Error build_fuse_mount_options(std::string_view source,
                                           const MountOptions& options,
                                           std::string& out);

// Fail-closed caller identity capture, supplementary group resolution via
// fuse_req_getgroups(), and runtime UID-range / root-squash enforcement.
[[nodiscard]] Error apply_mount_security_policy(const MountOptions& options,
                                                CallerContext& ctx) noexcept;
[[nodiscard]] Error resolve_caller_context(const RawFuseContext* raw_ctx,
                                           GetGroupsFn get_groups,
                                           void* user_data,
                                           const MountOptions& options,
                                           CallerContext& out);

// access(2) fails closed to ENOSYS so the kernel enforces mode/ACL checks until
// PERF-001 wires full PosixAuthEnforcer evaluation.
[[nodiscard]] constexpr int access_default_errno() noexcept { return ENOSYS; }
void handle_access_request(Request request) noexcept;

// Portable struct stat timespec accessors and overflow-safe timestamp math.
[[nodiscard]] struct timespec& stat_atime(struct stat& st) noexcept;
[[nodiscard]] const struct timespec& stat_atime(const struct stat& st) noexcept;
[[nodiscard]] struct timespec& stat_mtime(struct stat& st) noexcept;
[[nodiscard]] const struct timespec& stat_mtime(const struct stat& st) noexcept;
[[nodiscard]] struct timespec& stat_ctime(struct stat& st) noexcept;
[[nodiscard]] const struct timespec& stat_ctime(const struct stat& st) noexcept;

[[nodiscard]] Error ns_to_timespec(std::int64_t ns,
                                   struct timespec& out) noexcept;
[[nodiscard]] Error timespec_to_ns(const struct timespec& ts,
                                   std::int64_t& out_ns) noexcept;
[[nodiscard]] Error fill_stat_from_inode(const Inode& inode,
                                         struct stat& out) noexcept;
[[nodiscard]] Error populate_setattr_from_stat(
    const struct stat& attributes, int to_set, SetattrMask mask,
    const struct timespec* now_override, ModelSetattr& out) noexcept;

[[nodiscard]] constexpr std::uint64_t encode_readdir_offset(
    std::uint64_t generation, std::size_t next_index) noexcept {
  return ((generation & 0x7fffffffULL) << 32U) |
         (static_cast<std::uint64_t>(next_index) & 0xffffffffULL);
}

// Creates a traditional /dev/fuse libfuse3 low-level session using the pinned
// <fuse3/fuse_lowlevel.h> ABI on Linux. Non-Linux hosts report ENOSYS.
[[nodiscard]] std::shared_ptr<LowLevelSession> make_libfuse_session();
[[nodiscard]] std::shared_ptr<LowLevelSession> make_libfuse_session(
    const MountOptions& options);

class LowLevelMount final {
 public:
  explicit LowLevelMount(Dispatcher& dispatcher,
                         std::shared_ptr<LowLevelSession> session = {});
  explicit LowLevelMount(Dispatcher& dispatcher, const MountOptions& options,
                         std::shared_ptr<LowLevelSession> session = {});
  ~LowLevelMount();
  LowLevelMount(const LowLevelMount&) = delete;
  LowLevelMount& operator=(const LowLevelMount&) = delete;

  [[nodiscard]] Error start(std::string_view mountpoint);
  [[nodiscard]] Error stop() noexcept;
  [[nodiscard]] MountState state() const noexcept;
  [[nodiscard]] Error last_error() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::core
