#pragma once

#include <harnessfs/platform/cluster/posix_auth.hpp>
#include <harnessfs/platform/cluster/version_shadow_hook.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace harnessfs::client::core {

using Bytes = std::vector<std::byte>;

struct Error {
  int number{};
  [[nodiscard]] explicit operator bool() const noexcept { return number != 0; }
  friend constexpr bool operator==(const Error&, const Error&) = default;
};

struct Inode {
  std::uint64_t number{};
  std::uint64_t generation{};
  std::uint64_t data_generation{};
  std::uint64_t size{};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint32_t links{1};
  std::uint64_t device{};
  std::uint64_t blocks{};
  std::int64_t atime_ns{};
  std::int64_t mtime_ns{};
  std::int64_t ctime_ns{};
  friend constexpr bool operator==(const Inode&, const Inode&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) noexcept(
      std::is_nothrow_move_constructible_v<T>) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(int error) noexcept {
    Result result;
    result.error_ = {error};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & noexcept { return *value_; }
  [[nodiscard]] const T& value() const& noexcept { return *value_; }
  [[nodiscard]] T&& value() && noexcept { return std::move(*value_); }
  [[nodiscard]] Error error() const noexcept { return error_; }

 private:
  std::optional<T> value_{};
  Error error_{};
};

struct ModelOpen {
  std::uint64_t token{};
  Inode inode{};
};

struct ModelRead {
  Bytes bytes;
  Inode inode{};
};

struct ModelWrite {
  std::size_t count{};
  Inode inode{};
  bool published{};
};

struct ModelCreate {
  std::uint64_t token{};
  Inode inode{};
};

struct ModelSetattr {
  enum : unsigned {
    mode = 1U << 0, uid = 1U << 1, gid = 1U << 2, size = 1U << 3,
    atime = 1U << 4, mtime = 1U << 5,
  };
  unsigned fields{};
  Inode values{};
};

struct ModelDirectory {
  struct Entry {
    std::string name;
    Inode inode;
    std::uint64_t next_offset{0};
  };
  std::uint64_t parent{};
  std::uint64_t generation{};
  std::vector<Entry> entries;
};

struct ModelRename {
  Inode inode{};
  std::optional<std::uint64_t> replaced_inode{};
};

[[nodiscard]] inline constexpr std::uint64_t encode_page_gen_tag(
    std::uint64_t generation) noexcept {
  return 1ULL + (generation % 0x7ffffffeULL);
}

[[nodiscard]] inline constexpr std::uint64_t encode_page_offset(
    std::uint64_t generation, std::size_t next_index) noexcept {
  return (encode_page_gen_tag(generation) << 32U) |
         (static_cast<std::uint64_t>(next_index) & 0xffffffffULL);
}

struct ModelDirectoryPage {
  std::uint64_t parent{};
  std::uint64_t generation{};
  std::vector<ModelDirectory::Entry> entries;
  std::size_t start_index{};
  std::uint64_t next_offset{};
  bool has_more{false};
};

struct ModelStatfs {
  std::uint64_t blocks{}, free_blocks{}, available_blocks{};
  std::uint64_t files{}, free_files{};
  std::uint32_t block_size{4096}, name_max{255};
};

struct ModelLock {
  short type{};
  std::uint64_t start{}, length{}, owner{};
  std::int32_t pid{};
};

struct ForgetEntry {
  std::uint64_t inode{};
  std::uint64_t nlookup{};
};

struct CopyFileRangeParams {
  std::uint64_t src_inode{};
  std::uint64_t src_handle{};
  std::uint64_t src_offset{};
  std::uint64_t dst_inode{};
  std::uint64_t dst_handle{};
  std::uint64_t dst_offset{};
  std::size_t length{};
  std::uint32_t flags{};
};

// FileModel is the narrow boundary between low-level FUSE request handling and
// namespace/data publication. Tokens and inode generations are model-owned;
// no pointer or allocator ownership crosses this boundary.
class FileModel {
 public:
  virtual ~FileModel() = default;
  [[nodiscard]] virtual Result<Inode> lookup(std::uint64_t parent,
                                             std::string_view name) = 0;
  [[nodiscard]] virtual Result<Inode> getattr(std::uint64_t inode) = 0;
  [[nodiscard]] virtual Result<ModelOpen> open(std::uint64_t inode,
                                               std::uint64_t generation,
                                               int flags) = 0;
  [[nodiscard]] virtual Result<ModelRead> read(std::uint64_t token,
                                               std::uint64_t offset,
                                               std::size_t size) = 0;
  [[nodiscard]] virtual Result<ModelWrite> write(
      std::uint64_t token, std::uint64_t offset, std::span<const std::byte> data,
      bool append, bool synchronous) = 0;
  [[nodiscard]] virtual Result<Inode> flush(std::uint64_t token,
                                            bool data_only) = 0;
  [[nodiscard]] virtual Result<Inode> close(std::uint64_t token) = 0;

  [[nodiscard]] virtual Result<ModelWrite> write_buf(
      std::uint64_t token, std::uint64_t offset,
      std::span<const std::span<const std::byte>> buffers, bool append,
      bool synchronous) {
    if (buffers.empty()) {
      return write(token, offset, {}, append, synchronous);
    }
    if (buffers.size() == 1U) {
      return write(token, offset, buffers[0], append, synchronous);
    }
    std::size_t total = 0;
    std::uint64_t cursor = offset;
    ModelWrite last{};
    for (std::size_t i = 0; i < buffers.size(); ++i) {
      const bool publish_now = synchronous && (i + 1U == buffers.size());
      auto res = write(token, cursor, buffers[i], append, publish_now);
      if (!res) return res;
      total += res.value().count;
      cursor += res.value().count;
      last = res.value();
    }
    last.count = total;
    return Result<ModelWrite>::success(std::move(last));
  }

  // Namespace mutations are optional for read-only backends.  Production
  // mounts implement them; the defaults make that boundary fail closed.
  [[nodiscard]] virtual Result<ModelCreate> create(
      std::uint64_t, std::string_view, std::uint32_t, int,
      std::uint32_t = 0, std::uint32_t = 0) {
    return Result<ModelCreate>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<Inode> truncate(std::uint64_t, std::uint64_t,
                                               std::uint64_t) {
    return Result<Inode>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<Inode> rename(
      std::uint64_t, std::string_view, std::uint64_t, std::string_view,
      unsigned) {
    return Result<Inode>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<ModelRename> rename_tracking(
      std::uint64_t parent, std::string_view name, std::uint64_t new_parent,
      std::string_view new_name, unsigned flags) {
    auto res = rename(parent, name, new_parent, new_name, flags);
    if (!res) return Result<ModelRename>::failure(res.error().number);
    return Result<ModelRename>::success({res.value(), std::nullopt});
  }
  [[nodiscard]] virtual Result<Inode> unlink(std::uint64_t,
                                             std::string_view) {
    return Result<Inode>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<Inode> setattr(std::uint64_t,
      const ModelSetattr&, std::uint64_t) { return Result<Inode>::failure(EOPNOTSUPP); }
  [[nodiscard]] virtual Result<Bytes> readlink(std::uint64_t) {
    return Result<Bytes>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<Inode> make_node(std::uint64_t, std::string_view,
      std::uint32_t, std::uint64_t, std::span<const std::byte>,
      std::uint32_t, std::uint32_t) { return Result<Inode>::failure(EOPNOTSUPP); }
  [[nodiscard]] virtual Result<Inode> link(std::uint64_t, std::uint64_t,
      std::string_view) { return Result<Inode>::failure(EOPNOTSUPP); }
  [[nodiscard]] virtual Result<Inode> rmdir(std::uint64_t, std::string_view) {
    return Result<Inode>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<ModelDirectory> directory(std::uint64_t) {
    return Result<ModelDirectory>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<ModelDirectoryPage> directory_page(
      std::uint64_t inode, std::uint64_t offset, std::size_t max_entries) {
    auto full = directory(inode);
    if (!full) return Result<ModelDirectoryPage>::failure(full.error().number);
    const std::uint64_t gen = full.value().generation;
    const std::size_t begin =
        offset == 0 ? 0U : static_cast<std::size_t>(offset & 0xffffffffULL);
    if (offset != 0) {
      if ((offset >> 32U) != encode_page_gen_tag(gen)) {
        return Result<ModelDirectoryPage>::failure(ESTALE);
      }
    }
    ModelDirectoryPage page{inode, gen, {}, begin, 0, false};
    const std::size_t total = full.value().entries.size();
    if (begin < total && max_entries > 0) {
      const std::size_t end =
          begin + std::min(max_entries, total - begin);
      page.entries.reserve(end - begin);
      for (std::size_t i = begin; i < end; ++i) {
        auto entry = std::move(full.value().entries[i]);
        entry.next_offset = encode_page_offset(gen, i + 1);
        page.entries.push_back(std::move(entry));
      }
      if (end < total) {
        page.has_more = true;
        page.next_offset = encode_page_offset(gen, end);
      }
    }
    return Result<ModelDirectoryPage>::success(std::move(page));
  }
  [[nodiscard]] virtual Result<Inode> setxattr(std::uint64_t, std::string_view,
      std::span<const std::byte>, int) { return Result<Inode>::failure(EOPNOTSUPP); }
  [[nodiscard]] virtual Result<Bytes> getxattr(std::uint64_t, std::string_view) {
    return Result<Bytes>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<Bytes> listxattr(std::uint64_t) {
    return Result<Bytes>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<Inode> removexattr(std::uint64_t,
      std::string_view) { return Result<Inode>::failure(EOPNOTSUPP); }
  [[nodiscard]] virtual Result<ModelStatfs> statfs() {
    return Result<ModelStatfs>::failure(EOPNOTSUPP);
  }
  [[nodiscard]] virtual Result<Inode> fallocate(std::uint64_t, int,
      std::uint64_t, std::uint64_t) { return Result<Inode>::failure(EOPNOTSUPP); }
  [[nodiscard]] virtual Result<std::uint64_t> seek(std::uint64_t,
      std::uint64_t, int) { return Result<std::uint64_t>::failure(EOPNOTSUPP); }
  [[nodiscard]] virtual Result<ModelLock> get_lock(std::uint64_t,
      const ModelLock&) { return Result<ModelLock>::failure(EOPNOTSUPP); }
  [[nodiscard]] virtual Error set_lock(std::uint64_t, const ModelLock&, bool) {
    return {EOPNOTSUPP};
  }
  virtual void forget(std::uint64_t, std::uint64_t) noexcept {}
  [[nodiscard]] virtual Error ficlone(std::uint64_t, std::uint64_t) {
    return {EOPNOTSUPP};
  }
  [[nodiscard]] virtual Result<std::size_t> copy_file_range(
      const CopyFileRangeParams&) {
    return Result<std::size_t>::failure(EOPNOTSUPP);
  }
};

// A deterministic model useful for the standalone client and contract tests.
// Writes are private to their open token until flush, a synchronous write, or
// close publishes a new data generation. Inode generations never change when
// only file contents change.
class MemoryFileModel final : public FileModel {
 public:
  MemoryFileModel();
  ~MemoryFileModel() override;
  MemoryFileModel(MemoryFileModel&&) noexcept;
  MemoryFileModel& operator=(MemoryFileModel&&) noexcept;
  MemoryFileModel(const MemoryFileModel&) = delete;
  MemoryFileModel& operator=(const MemoryFileModel&) = delete;

  [[nodiscard]] Error add_regular_file(std::uint64_t parent,
                                       std::string_view name, Inode inode,
                                       std::span<const std::byte> contents);
  [[nodiscard]] Result<Inode> lookup(std::uint64_t parent,
                                     std::string_view name) override;
  [[nodiscard]] Result<Inode> getattr(std::uint64_t inode) override;
  [[nodiscard]] Result<ModelOpen> open(std::uint64_t inode,
                                       std::uint64_t generation,
                                       int flags) override;
  [[nodiscard]] Result<ModelRead> read(std::uint64_t token,
                                       std::uint64_t offset,
                                       std::size_t size) override;
  [[nodiscard]] Result<ModelWrite> write(
      std::uint64_t token, std::uint64_t offset, std::span<const std::byte> data,
      bool append, bool synchronous) override;
  [[nodiscard]] Result<Inode> flush(std::uint64_t token,
                                    bool data_only) override;
  [[nodiscard]] Result<Inode> close(std::uint64_t token) override;
  [[nodiscard]] Result<ModelDirectory> directory(std::uint64_t inode) override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class InodeCache {
 public:
  InodeCache();
  ~InodeCache();
  // Newer inode generations replace older incarnations. Within one inode
  // generation only a nondecreasing data generation may replace the entry.
  [[nodiscard]] Error remember(const Inode& inode);
  [[nodiscard]] Error remember(
      const Inode& inode, std::optional<std::uint64_t> ttl_ns,
      std::optional<std::uint64_t> expected_epoch = std::nullopt,
      bool is_mutation = false);
  [[nodiscard]] Error remember_dentry(
      std::uint64_t parent, std::string_view name, const Inode& inode,
      std::optional<std::uint64_t> ttl_ns = std::nullopt,
      std::optional<std::uint64_t> expected_epoch = std::nullopt,
      bool is_mutation = false);
  [[nodiscard]] Error invalidate_entry_and_remember(
      std::uint64_t parent, std::string_view name, const Inode& inode,
      std::optional<std::uint64_t> ttl_ns, std::uint64_t expected_epoch);
  [[nodiscard]] std::uint64_t invalidation_epoch() const noexcept;
  [[nodiscard]] Result<Inode> find(std::uint64_t inode,
                                   std::uint64_t generation) const;
  [[nodiscard]] Result<Inode> find_latest(std::uint64_t inode) const;
  [[nodiscard]] Result<Inode> find_entry(std::uint64_t parent,
                                         std::string_view name) const;
  void invalidate(std::uint64_t inode, std::uint64_t generation);
  void invalidate_inode(std::uint64_t inode);
  void invalidate_entry(std::uint64_t parent, std::string_view name);
  void record_lookup(std::uint64_t inode, std::uint64_t count = 1);
  [[nodiscard]] std::uint64_t forget(std::uint64_t inode,
                                     std::uint64_t nlookup);
  [[nodiscard]] std::uint64_t nlookup_count(std::uint64_t inode) const noexcept;
  void clear();
  [[nodiscard]] std::size_t size() const noexcept;

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};

struct OpenReply {
  std::uint64_t handle{};
  bool direct_io{true};
  bool keep_cache{false};
};

class ReplySink {
 public:
  virtual ~ReplySink() = default;
  virtual void error(int number) noexcept = 0;
  virtual void entry(const Inode& inode) noexcept = 0;
  virtual void attributes(const Inode& inode) noexcept = 0;
  virtual void opened(const OpenReply& reply) noexcept = 0;
  virtual void created(const Inode&, const OpenReply&) noexcept { error(EIO); }
  virtual void data(std::span<const std::byte> bytes) noexcept = 0;
  virtual void written(std::size_t count) noexcept = 0;
  virtual void empty() noexcept = 0;
  virtual void directory(const ModelDirectory&, std::uint64_t,
                         std::size_t) noexcept { error(EIO); }
  virtual void statfs(const ModelStatfs&) noexcept { error(EIO); }
  virtual void size(std::size_t) noexcept { error(EIO); }
  virtual void locked(const ModelLock&) noexcept { error(EIO); }
  virtual void seeked(std::uint64_t) noexcept { error(EIO); }
  virtual void set_cache_ttl(double /*attr_timeout_s*/,
                             double /*entry_timeout_s*/) noexcept {}
  virtual std::size_t directory_page(const ModelDirectoryPage& page,
                                     std::size_t max_bytes,
                                     bool /*plus*/) noexcept {
    ModelDirectory legacy{page.parent, page.generation, page.entries};
    directory(legacy, 0, max_bytes);
    return page.entries.size();
  }
  virtual void copied(std::size_t count) noexcept { written(count); }
};

// Move-only ownership mirrors fuse_req_t: exactly one terminal reply consumes
// a request. Dropping an unreplied request deterministically returns EIO.
class Request final {
 public:
  Request(std::uint64_t id, std::unique_ptr<ReplySink> sink) noexcept;
  ~Request();
  Request(Request&&) noexcept;
  Request& operator=(Request&&) noexcept;
  Request(const Request&) = delete;
  Request& operator=(const Request&) = delete;

  [[nodiscard]] std::uint64_t id() const noexcept;
  [[nodiscard]] bool pending() const noexcept;
  void reply_error(int number) noexcept;
  void reply_entry(const Inode& inode) noexcept;
  void reply_entry(const Inode& inode, double attr_ttl_s,
                   double entry_ttl_s) noexcept;
  void reply_attributes(const Inode& inode) noexcept;
  void reply_attributes(const Inode& inode, double attr_ttl_s) noexcept;
  void reply_open(const OpenReply& reply) noexcept;
  void reply_create(const Inode& inode, const OpenReply& reply) noexcept;
  void reply_create(const Inode& inode, const OpenReply& reply,
                    double attr_ttl_s, double entry_ttl_s) noexcept;
  void reply_data(std::span<const std::byte> bytes) noexcept;
  void reply_written(std::size_t count) noexcept;
  void reply_copied(std::size_t count) noexcept;
  void reply_empty() noexcept;
  void reply_directory(const ModelDirectory&, std::uint64_t, std::size_t) noexcept;
  std::size_t reply_directory_page(const ModelDirectoryPage& page,
                                   std::size_t size, bool plus,
                                   double attr_ttl_s = 0.0,
                                   double entry_ttl_s = 0.0) noexcept;
  void reply_statfs(const ModelStatfs&) noexcept;
  void reply_size(std::size_t) noexcept;
  void reply_lock(const ModelLock&) noexcept;
  void reply_seek(std::uint64_t) noexcept;

 private:
  std::uint64_t id_{};
  std::unique_ptr<ReplySink> sink_;
};

struct MountLoopPolicy {
  unsigned int max_threads{16};
  unsigned int max_idle_threads{4};
  std::uint16_t max_background{64};
  std::uint16_t congestion_threshold{48};
  double max_attr_ttl_s{1.0};
  double max_entry_ttl_s{1.0};
};

struct DispatcherOptions {
  platform::cluster::PosixAuthEnforcer* auth_enforcer{nullptr};
  platform::cluster::VersionShadowHook* version_shadow{nullptr};
  platform::ports::CapabilityAuthPort* capability_auth{nullptr};
  platform::ports::MetadataStateMachinePort* metadata_port{nullptr};
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  platform::ports::AuthorityScope authority_scope{};
  std::vector<platform::crypto::Byte> capability_token{};
  std::uint64_t capability_lease_ttl_ns{0};
  MountLoopPolicy loop_policy{};
};

using DispatcherDependencies = DispatcherOptions;

// Supported open flags are O_RDONLY/O_WRONLY/O_RDWR, O_APPEND, O_TRUNC,
// O_SYNC/O_DSYNC, O_NONBLOCK, O_CLOEXEC, O_DIRECT, and O_LARGEFILE where
// defined. O_DIRECTORY returns ENOTDIR. Creation, O_PATH, O_TMPFILE, and all
// unknown flags return EOPNOTSUPP; O_TRUNC without write access returns EINVAL.
class Dispatcher {
 public:
  using InvalidationCallback = std::function<void(
      std::uint64_t inode, std::uint64_t parent, std::string_view name)>;

  explicit Dispatcher(std::shared_ptr<FileModel> model,
                      std::shared_ptr<InodeCache> cache = {},
                      DispatcherOptions options = {});
  ~Dispatcher();
  Dispatcher(Dispatcher&&) noexcept;
  Dispatcher& operator=(Dispatcher&&) noexcept;
  Dispatcher(const Dispatcher&) = delete;
  Dispatcher& operator=(const Dispatcher&) = delete;

  void lookup(Request request, std::uint64_t parent, std::string_view name);
  void lookup(Request request, std::uint64_t parent, std::string_view name,
              const platform::cluster::CallerIdentity& caller);
  void getattr(Request request, std::uint64_t inode);
  void getattr(Request request, std::uint64_t inode,
               const platform::cluster::CallerIdentity& caller);
  void access(Request request, std::uint64_t inode,
              const platform::cluster::CallerIdentity& caller, int mask);
  void open(Request request, std::uint64_t inode, int flags);
  void open(Request request, std::uint64_t inode, int flags,
            const platform::cluster::CallerIdentity& caller);
  void create(Request request, std::uint64_t parent, std::string_view name,
              std::uint32_t mode, int flags, std::uint32_t uid = 0,
              std::uint32_t gid = 0);
  void create(Request request, std::uint64_t parent, std::string_view name,
              std::uint32_t mode, int flags,
              const platform::cluster::CallerIdentity& caller);
  void read(Request request, std::uint64_t inode, std::uint64_t handle,
            std::uint64_t offset, std::size_t size);
  void write(Request request, std::uint64_t inode, std::uint64_t handle,
             std::uint64_t offset, std::span<const std::byte> data);
  void write_buf(Request request, std::uint64_t inode, std::uint64_t handle,
                 std::uint64_t offset,
                 std::span<const std::span<const std::byte>> buffers);
  void write_buf_prereserved(Request request, std::uint64_t inode,
                             std::uint64_t handle, std::uint64_t offset,
                             std::span<const std::span<const std::byte>> buffers);
  void flush(Request request, std::uint64_t inode, std::uint64_t handle,
             bool data_only);
  void release(Request request, std::uint64_t inode, std::uint64_t handle);
  void truncate(Request request, std::uint64_t inode, std::uint64_t size,
                std::uint64_t handle = 0);
  void rename(Request request, std::uint64_t parent, std::string_view name,
              std::uint64_t new_parent, std::string_view new_name,
              unsigned flags);
  void rename(Request request, std::uint64_t parent, std::string_view name,
              std::uint64_t new_parent, std::string_view new_name,
              unsigned flags, const platform::cluster::CallerIdentity& caller);
  void unlink(Request request, std::uint64_t parent, std::string_view name);
  void unlink(Request request, std::uint64_t parent, std::string_view name,
              const platform::cluster::CallerIdentity& caller);
  void setattr(Request, std::uint64_t, const ModelSetattr&, std::uint64_t = 0);
  void setattr(Request, std::uint64_t, const ModelSetattr&, std::uint64_t,
               const platform::cluster::CallerIdentity& caller);
  void readlink(Request, std::uint64_t);
  void make_node(Request, std::uint64_t, std::string_view, std::uint32_t,
                 std::uint64_t, std::span<const std::byte>, std::uint32_t,
                 std::uint32_t);
  void make_node(Request, std::uint64_t, std::string_view, std::uint32_t,
                 std::uint64_t, std::span<const std::byte>,
                 const platform::cluster::CallerIdentity& caller);
  void link(Request, std::uint64_t, std::uint64_t, std::string_view);
  void link(Request, std::uint64_t, std::uint64_t, std::string_view,
            const platform::cluster::CallerIdentity& caller);
  void rmdir(Request, std::uint64_t, std::string_view);
  void rmdir(Request, std::uint64_t, std::string_view,
             const platform::cluster::CallerIdentity& caller);
  void opendir(Request, std::uint64_t inode);
  void opendir(Request, std::uint64_t inode,
               const platform::cluster::CallerIdentity& caller);
  void releasedir(Request, std::uint64_t inode, std::uint64_t handle);
  void readdir(Request, std::uint64_t, std::uint64_t, std::size_t,
               std::uint64_t handle = 0);
  void readdir(Request, std::uint64_t, std::uint64_t, std::size_t,
               std::uint64_t handle,
               const platform::cluster::CallerIdentity& caller);
  void readdirplus(Request, std::uint64_t, std::uint64_t, std::size_t,
                   std::uint64_t handle = 0);
  void readdirplus(Request, std::uint64_t, std::uint64_t, std::size_t,
                   std::uint64_t handle,
                   const platform::cluster::CallerIdentity& caller);
  void setxattr(Request, std::uint64_t, std::string_view,
                std::span<const std::byte>, int);
  void setxattr(Request, std::uint64_t, std::string_view,
                std::span<const std::byte>, int,
                const platform::cluster::CallerIdentity& caller);
  void getxattr(Request, std::uint64_t, std::string_view, std::size_t);
  void getxattr(Request, std::uint64_t, std::string_view, std::size_t,
                const platform::cluster::CallerIdentity& caller);
  void listxattr(Request, std::uint64_t, std::size_t);
  void listxattr(Request, std::uint64_t, std::size_t,
                 const platform::cluster::CallerIdentity& caller);
  void removexattr(Request, std::uint64_t, std::string_view);
  void removexattr(Request, std::uint64_t, std::string_view,
                   const platform::cluster::CallerIdentity& caller);
  void statfs(Request);
  void fallocate(Request, std::uint64_t, std::uint64_t, int, std::uint64_t,
                 std::uint64_t);
  void seek(Request, std::uint64_t, std::uint64_t, std::uint64_t, int);
  void get_lock(Request, std::uint64_t, std::uint64_t, const ModelLock&);
  void set_lock(Request, std::uint64_t, std::uint64_t, const ModelLock&, bool);
  void forget(std::uint64_t inode, std::uint64_t nlookup) noexcept;
  void forget_multi(std::span<const ForgetEntry> entries) noexcept;
  void ficlone(Request, std::uint64_t src_inode, std::uint64_t dst_inode,
               const platform::cluster::CallerIdentity& caller);
  void copy_file_range(Request, const CopyFileRangeParams& params,
                       const platform::cluster::CallerIdentity& caller);

  void set_invalidation_callback(InvalidationCallback cb);
  [[nodiscard]] MountLoopPolicy loop_policy() const noexcept;
  [[nodiscard]] platform::ports::MetricsAndBudgetPort*
  metrics_and_budget() const noexcept;
  [[nodiscard]] bool has_posix_auth() const noexcept;
  [[nodiscard]] std::pair<double, double> current_cache_ttls() const noexcept;
  [[nodiscard]] std::shared_ptr<InodeCache> cache() const noexcept;
  [[nodiscard]] std::size_t open_handles() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::string_view describe_open_error(int number) noexcept;

}  // namespace harnessfs::client::core
