#pragma once

#include <cstddef>
#include <cstdint>
#include <cerrno>
#include <memory>
#include <span>
#include <string>
#include <string_view>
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
  static Result success(T value) {
    Result result;
    result.value_ = std::make_unique<T>(std::move(value));
    return result;
  }
  static Result failure(int error) {
    Result result;
    result.error_ = {error};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return value_ != nullptr;
  }
  [[nodiscard]] T& value() & noexcept { return *value_; }
  [[nodiscard]] const T& value() const& noexcept { return *value_; }
  [[nodiscard]] T&& value() && noexcept { return std::move(*value_); }
  [[nodiscard]] Error error() const noexcept { return error_; }

 private:
  std::unique_ptr<T> value_;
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
  struct Entry { std::string name; Inode inode; };
  std::uint64_t parent{};
  std::uint64_t generation{};
  std::vector<Entry> entries;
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
  [[nodiscard]] Result<Inode> find(std::uint64_t inode,
                                   std::uint64_t generation) const;
  void invalidate(std::uint64_t inode, std::uint64_t generation);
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
  void reply_attributes(const Inode& inode) noexcept;
  void reply_open(const OpenReply& reply) noexcept;
  void reply_create(const Inode& inode, const OpenReply& reply) noexcept;
  void reply_data(std::span<const std::byte> bytes) noexcept;
  void reply_written(std::size_t count) noexcept;
  void reply_empty() noexcept;
  void reply_directory(const ModelDirectory&, std::uint64_t, std::size_t) noexcept;
  void reply_statfs(const ModelStatfs&) noexcept;
  void reply_size(std::size_t) noexcept;
  void reply_lock(const ModelLock&) noexcept;
  void reply_seek(std::uint64_t) noexcept;

 private:
  std::uint64_t id_{};
  std::unique_ptr<ReplySink> sink_;
};

// Supported open flags are O_RDONLY/O_WRONLY/O_RDWR, O_APPEND, O_TRUNC,
// O_SYNC/O_DSYNC, O_NONBLOCK, O_CLOEXEC, and O_LARGEFILE where defined.
// O_DIRECTORY returns ENOTDIR. Creation, O_DIRECT, O_PATH, O_TMPFILE, and all
// unknown flags return EOPNOTSUPP; O_TRUNC without write access returns EINVAL.
class Dispatcher {
 public:
  explicit Dispatcher(std::shared_ptr<FileModel> model,
                      std::shared_ptr<InodeCache> cache = {});
  ~Dispatcher();
  Dispatcher(Dispatcher&&) noexcept;
  Dispatcher& operator=(Dispatcher&&) noexcept;
  Dispatcher(const Dispatcher&) = delete;
  Dispatcher& operator=(const Dispatcher&) = delete;

  void lookup(Request request, std::uint64_t parent, std::string_view name);
  void getattr(Request request, std::uint64_t inode);
  void open(Request request, std::uint64_t inode, int flags);
  void create(Request request, std::uint64_t parent, std::string_view name,
              std::uint32_t mode, int flags, std::uint32_t uid = 0,
              std::uint32_t gid = 0);
  void read(Request request, std::uint64_t inode, std::uint64_t handle,
            std::uint64_t offset, std::size_t size);
  void write(Request request, std::uint64_t inode, std::uint64_t handle,
             std::uint64_t offset, std::span<const std::byte> data);
  void flush(Request request, std::uint64_t inode, std::uint64_t handle,
             bool data_only);
  void release(Request request, std::uint64_t inode, std::uint64_t handle);
  void truncate(Request request, std::uint64_t inode, std::uint64_t size,
                std::uint64_t handle = 0);
  void rename(Request request, std::uint64_t parent, std::string_view name,
              std::uint64_t new_parent, std::string_view new_name,
              unsigned flags);
  void unlink(Request request, std::uint64_t parent, std::string_view name);
  void setattr(Request, std::uint64_t, const ModelSetattr&, std::uint64_t = 0);
  void readlink(Request, std::uint64_t);
  void make_node(Request, std::uint64_t, std::string_view, std::uint32_t,
                 std::uint64_t, std::span<const std::byte>, std::uint32_t,
                 std::uint32_t);
  void link(Request, std::uint64_t, std::uint64_t, std::string_view);
  void rmdir(Request, std::uint64_t, std::string_view);
  void readdir(Request, std::uint64_t, std::uint64_t, std::size_t);
  void setxattr(Request, std::uint64_t, std::string_view,
                std::span<const std::byte>, int);
  void getxattr(Request, std::uint64_t, std::string_view, std::size_t);
  void listxattr(Request, std::uint64_t, std::size_t);
  void removexattr(Request, std::uint64_t, std::string_view);
  void statfs(Request);
  void fallocate(Request, std::uint64_t, std::uint64_t, int, std::uint64_t,
                  std::uint64_t);
  void seek(Request, std::uint64_t, std::uint64_t, std::uint64_t, int);
  void get_lock(Request, std::uint64_t, std::uint64_t, const ModelLock&);
  void set_lock(Request, std::uint64_t, std::uint64_t, const ModelLock&, bool);

  [[nodiscard]] std::shared_ptr<InodeCache> cache() const noexcept;
  [[nodiscard]] std::size_t open_handles() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::string_view describe_open_error(int number) noexcept;

}  // namespace harnessfs::client::core
