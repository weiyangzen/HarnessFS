#include <harnessfs/client/core/core.hpp>

#include <atomic>
#include <cerrno>
#include <limits>
#include <mutex>
#include <unordered_map>
#include <utility>
#include <vector>

#include <fcntl.h>

namespace harnessfs::client::core {
namespace {

int normalized_error(int number) { return number > 0 ? number : EIO; }

int validate_open_flags(int flags) {
  const int access = flags & O_ACCMODE;
  if (access != O_RDONLY && access != O_WRONLY && access != O_RDWR) return EINVAL;
  if ((flags & O_TRUNC) != 0 && access == O_RDONLY) return EINVAL;
#ifdef O_TMPFILE
  if ((flags & O_TMPFILE) == O_TMPFILE) return EOPNOTSUPP;
#endif
#ifdef O_DIRECTORY
  if ((flags & O_DIRECTORY) != 0) return ENOTDIR;
#endif
#ifdef O_DIRECT
  if ((flags & O_DIRECT) != 0) return EOPNOTSUPP;
#endif
#ifdef O_PATH
  if ((flags & O_PATH) != 0) return EOPNOTSUPP;
#endif
  int supported = O_ACCMODE | O_APPEND | O_TRUNC | O_NONBLOCK;
  // The FUSE protocol uses the kernel O_LARGEFILE value even on 64-bit glibc,
  // where the userspace O_LARGEFILE macro is intentionally defined as zero.
#ifdef __linux__
  // execve opens the executable with the kernel-private __FMODE_EXEC bit in
  // addition to O_RDONLY/O_LARGEFILE.  FUSE forwards that bit in fi->flags.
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

bool synchronous(int flags) {
  int mask = 0;
#ifdef O_SYNC
  mask |= O_SYNC;
#endif
#ifdef O_DSYNC
  mask |= O_DSYNC;
#endif
  return (flags & mask) != 0;
}

}  // namespace

struct InodeCache::Impl {
  mutable std::mutex mutex;
  std::unordered_map<std::uint64_t, Inode> entries;
};

InodeCache::InodeCache() : impl_(std::make_shared<Impl>()) {}
InodeCache::~InodeCache() = default;

Error InodeCache::remember(const Inode& inode) {
  if (inode.number == 0 || inode.generation == 0 || inode.data_generation == 0) {
    return {EINVAL};
  }
  std::lock_guard lock(impl_->mutex);
  auto found = impl_->entries.find(inode.number);
  if (found != impl_->entries.end() &&
      (inode.generation < found->second.generation ||
       (inode.generation == found->second.generation &&
        inode.data_generation < found->second.data_generation))) {
    return {ESTALE};
  }
  impl_->entries.insert_or_assign(inode.number, inode);
  return {};
}

Result<Inode> InodeCache::find(std::uint64_t inode,
                               std::uint64_t generation) const {
  std::lock_guard lock(impl_->mutex);
  auto found = impl_->entries.find(inode);
  if (found == impl_->entries.end()) return Result<Inode>::failure(ENOENT);
  if (found->second.generation != generation) {
    return Result<Inode>::failure(ESTALE);
  }
  return Result<Inode>::success(found->second);
}

void InodeCache::invalidate(std::uint64_t inode, std::uint64_t generation) {
  std::lock_guard lock(impl_->mutex);
  auto found = impl_->entries.find(inode);
  if (found != impl_->entries.end() && found->second.generation == generation) {
    impl_->entries.erase(found);
  }
}

void InodeCache::clear() {
  std::lock_guard lock(impl_->mutex);
  impl_->entries.clear();
}

std::size_t InodeCache::size() const noexcept {
  std::lock_guard lock(impl_->mutex);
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
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->entry(inode);
}

void Request::reply_attributes(const Inode& inode) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->attributes(inode);
}

void Request::reply_open(const OpenReply& reply) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
  sink->opened(reply);
}

void Request::reply_create(const Inode& inode,
                           const OpenReply& reply) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_);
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
void Request::reply_statfs(const ModelStatfs& value) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_); sink->statfs(value);
}
void Request::reply_size(std::size_t value) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_); sink->size(value);
}
void Request::reply_lock(const ModelLock& value) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_); sink->locked(value);
}
void Request::reply_seek(std::uint64_t value) noexcept {
  if (!sink_) return;
  auto sink = std::move(sink_); sink->seeked(value);
}

struct Dispatcher::Impl {
  struct Handle {
    std::mutex mutex;
    std::uint64_t model_token{};
    std::uint64_t inode{};
    std::uint64_t generation{};
    int flags{};
    bool closing{};
  };

  std::shared_ptr<Handle> find_handle(std::uint64_t value,
                                      std::uint64_t inode) const {
    std::lock_guard lock(handles_mutex);
    const auto found = handles.find(value);
    if (found == handles.end() || found->second->inode != inode) return {};
    return found->second;
  }

  std::shared_ptr<FileModel> model;
  std::shared_ptr<InodeCache> cache;
  mutable std::mutex handles_mutex;
  std::unordered_map<std::uint64_t, std::shared_ptr<Handle>> handles;
  std::uint64_t next_handle{1};

  ~Impl() {
    std::vector<std::shared_ptr<Handle>> remaining;
    {
      std::lock_guard lock(handles_mutex);
      for (const auto& [value, handle] : handles) {
        (void)value;
        remaining.push_back(handle);
      }
      handles.clear();
    }
    for (const auto& handle : remaining) {
      std::lock_guard operation(handle->mutex);
      if (!handle->closing && model) {
        handle->closing = true;
        try {
          (void)model->close(handle->model_token);
        } catch (...) {
          // Destruction is fail-stop cleanup and cannot surface model errors.
        }
      }
    }
  }
};

Dispatcher::Dispatcher(std::shared_ptr<FileModel> model,
                       std::shared_ptr<InodeCache> cache)
    : impl_(std::make_unique<Impl>()) {
  impl_->model = std::move(model);
  impl_->cache = cache ? std::move(cache) : std::make_shared<InodeCache>();
}

Dispatcher::~Dispatcher() = default;
Dispatcher::Dispatcher(Dispatcher&&) noexcept = default;
Dispatcher& Dispatcher::operator=(Dispatcher&&) noexcept = default;

void Dispatcher::lookup(Request request, std::uint64_t parent,
                        std::string_view name) {
  if (!impl_->model) {
    request.reply_error(ENODEV);
    return;
  }
  auto result = impl_->model->lookup(parent, name);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto cache_error = impl_->cache->remember(result.value());
  if (cache_error) {
    request.reply_error(cache_error.number);
    return;
  }
  request.reply_entry(result.value());
}

void Dispatcher::getattr(Request request, std::uint64_t inode) {
  if (!impl_->model) {
    request.reply_error(ENODEV);
    return;
  }
  auto result = impl_->model->getattr(inode);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto cache_error = impl_->cache->remember(result.value());
  if (cache_error) {
    request.reply_error(cache_error.number);
    return;
  }
  request.reply_attributes(result.value());
}

void Dispatcher::open(Request request, std::uint64_t inode, int flags) {
  const int flag_error = validate_open_flags(flags);
  if (flag_error != 0) {
    request.reply_error(flag_error);
    return;
  }
  if (!impl_->model) {
    request.reply_error(ENODEV);
    return;
  }
  auto attributes = impl_->model->getattr(inode);
  if (!attributes) {
    request.reply_error(attributes.error().number);
    return;
  }
  auto opened = impl_->model->open(inode, attributes.value().generation, flags);
  if (!opened) {
    request.reply_error(opened.error().number);
    return;
  }
  const auto cache_error = impl_->cache->remember(opened.value().inode);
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
    std::lock_guard lock(impl_->handles_mutex);
    if (impl_->next_handle == 0) {
      (void)impl_->model->close(opened.value().token);
      request.reply_error(EOVERFLOW);
      return;
    }
    value = impl_->next_handle++;
    impl_->handles.emplace(value, std::move(handle));
  }
  request.reply_open({value, false, false});
}

void Dispatcher::create(Request request, std::uint64_t parent,
                        std::string_view name, std::uint32_t mode, int flags,
                        std::uint32_t uid, std::uint32_t gid) {
  const int model_flags = flags & ~(O_CREAT | O_EXCL);
  const int flag_error = validate_open_flags(model_flags);
  if (flag_error != 0) {
    request.reply_error(flag_error);
    return;
  }
  if (!impl_->model) {
    request.reply_error(ENODEV);
    return;
  }
  auto created = impl_->model->create(parent, name, mode, model_flags, uid, gid);
  if (!created) {
    request.reply_error(created.error().number);
    return;
  }
  const auto cache_error = impl_->cache->remember(created.value().inode);
  if (cache_error) {
    (void)impl_->model->close(created.value().token);
    request.reply_error(cache_error.number);
    return;
  }
  auto handle = std::make_shared<Impl::Handle>();
  handle->model_token = created.value().token;
  handle->inode = created.value().inode.number;
  handle->generation = created.value().inode.generation;
  handle->flags = model_flags;
  std::uint64_t value{};
  {
    std::lock_guard lock(impl_->handles_mutex);
    if (impl_->next_handle == 0) {
      (void)impl_->model->close(created.value().token);
      request.reply_error(EOVERFLOW);
      return;
    }
    value = impl_->next_handle++;
    impl_->handles.emplace(value, std::move(handle));
  }
  request.reply_create(created.value().inode, {value, false, false});
}

void Dispatcher::read(Request request, std::uint64_t inode,
                      std::uint64_t handle, std::uint64_t offset,
                      std::size_t size) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) {
    request.reply_error(EBADF);
    return;
  }
  std::lock_guard operation(opened->mutex);
  if (opened->closing) {
    request.reply_error(EBADF);
    return;
  }
  auto result = impl_->model->read(opened->model_token, offset, size);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  if (result.value().inode.generation != opened->generation) {
    request.reply_error(ESTALE);
    return;
  }
  request.reply_data(result.value().bytes);
}

void Dispatcher::write(Request request, std::uint64_t inode,
                       std::uint64_t handle, std::uint64_t offset,
                       std::span<const std::byte> data) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) {
    request.reply_error(EBADF);
    return;
  }
  std::lock_guard operation(opened->mutex);
  if (opened->closing) {
    request.reply_error(EBADF);
    return;
  }
  auto result = impl_->model->write(opened->model_token, offset, data,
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
    const auto error = impl_->cache->remember(result.value().inode);
    if (error) {
      request.reply_error(error.number);
      return;
    }
  }
  request.reply_written(result.value().count);
}

void Dispatcher::flush(Request request, std::uint64_t inode,
                       std::uint64_t handle, bool data_only) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) {
    request.reply_error(EBADF);
    return;
  }
  std::lock_guard operation(opened->mutex);
  if (opened->closing) {
    request.reply_error(EBADF);
    return;
  }
  auto result = impl_->model->flush(opened->model_token, data_only);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto error = impl_->cache->remember(result.value());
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
  {
    std::lock_guard operation(opened->mutex);
    if (opened->closing) {
      request.reply_error(EBADF);
      return;
    }
    opened->closing = true;
    result = impl_->model->close(opened->model_token);
  }
  {
    std::lock_guard lock(impl_->handles_mutex);
    impl_->handles.erase(handle);
  }
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto error = impl_->cache->remember(result.value());
  if (error) {
    request.reply_error(error.number);
    return;
  }
  request.reply_empty();
}

void Dispatcher::truncate(Request request, std::uint64_t inode,
                          std::uint64_t size, std::uint64_t handle) {
  if (!impl_->model) {
    request.reply_error(ENODEV);
    return;
  }
  std::uint64_t token = 0;
  std::shared_ptr<Impl::Handle> opened;
  if (handle != 0) {
    opened = impl_->find_handle(handle, inode);
    if (!opened) {
      request.reply_error(EBADF);
      return;
    }
    opened->mutex.lock();
    if (opened->closing) {
      opened->mutex.unlock();
      request.reply_error(EBADF);
      return;
    }
    token = opened->model_token;
  }
  auto result = impl_->model->truncate(inode, size, token);
  if (opened) opened->mutex.unlock();
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  const auto error = impl_->cache->remember(result.value());
  if (error) {
    request.reply_error(error.number);
    return;
  }
  request.reply_attributes(result.value());
}

void Dispatcher::rename(Request request, std::uint64_t parent,
                        std::string_view name, std::uint64_t new_parent,
                        std::string_view new_name, unsigned flags) {
  if (!impl_->model) {
    request.reply_error(ENODEV);
    return;
  }
  auto result = impl_->model->rename(parent, name, new_parent, new_name, flags);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  request.reply_empty();
}

void Dispatcher::unlink(Request request, std::uint64_t parent,
                        std::string_view name) {
  if (!impl_->model) {
    request.reply_error(ENODEV);
    return;
  }
  auto result = impl_->model->unlink(parent, name);
  if (!result) {
    request.reply_error(result.error().number);
    return;
  }
  request.reply_empty();
}

void Dispatcher::setattr(Request request, std::uint64_t inode,
                         const ModelSetattr& changes, std::uint64_t handle) {
  std::shared_ptr<Impl::Handle> opened;
  std::uint64_t token{};
  if (handle != 0) {
    opened = impl_->find_handle(handle, inode);
    if (!opened) { request.reply_error(EBADF); return; }
    opened->mutex.lock();
    if (opened->closing) { opened->mutex.unlock(); request.reply_error(EBADF); return; }
    token = opened->model_token;
  }
  auto result = impl_->model->setattr(inode, changes, token);
  if (opened) opened->mutex.unlock();
  if (!result) { request.reply_error(result.error().number); return; }
  (void)impl_->cache->remember(result.value());
  request.reply_attributes(result.value());
}

void Dispatcher::readlink(Request request, std::uint64_t inode) {
  auto result = impl_->model->readlink(inode);
  if (!result) request.reply_error(result.error().number);
  else request.reply_data(result.value());
}

void Dispatcher::make_node(Request request, std::uint64_t parent,
    std::string_view name, std::uint32_t mode, std::uint64_t device,
    std::span<const std::byte> target, std::uint32_t uid, std::uint32_t gid) {
  auto result = impl_->model->make_node(parent, name, mode, device, target, uid, gid);
  if (!result) { request.reply_error(result.error().number); return; }
  (void)impl_->cache->remember(result.value()); request.reply_entry(result.value());
}

void Dispatcher::link(Request request, std::uint64_t inode,
                      std::uint64_t parent, std::string_view name) {
  auto result = impl_->model->link(inode, parent, name);
  if (!result) { request.reply_error(result.error().number); return; }
  (void)impl_->cache->remember(result.value()); request.reply_entry(result.value());
}

void Dispatcher::rmdir(Request request, std::uint64_t parent,
                       std::string_view name) {
  auto result = impl_->model->rmdir(parent, name);
  if (!result) request.reply_error(result.error().number); else request.reply_empty();
}

void Dispatcher::readdir(Request request, std::uint64_t inode,
                         std::uint64_t offset, std::size_t size) {
  auto result = impl_->model->directory(inode);
  if (!result) { request.reply_error(result.error().number); return; }
  request.reply_directory(result.value(), offset, size);
}

void Dispatcher::setxattr(Request request, std::uint64_t inode,
                          std::string_view name, std::span<const std::byte> value,
                          int flags) {
  auto result = impl_->model->setxattr(inode, name, value, flags);
  if (!result) request.reply_error(result.error().number); else request.reply_empty();
}
void Dispatcher::getxattr(Request request, std::uint64_t inode,
                          std::string_view name, std::size_t size) {
  auto result = impl_->model->getxattr(inode, name);
  if (!result) { request.reply_error(result.error().number); return; }
  if (size == 0) request.reply_size(result.value().size());
  else if (size < result.value().size()) request.reply_error(ERANGE);
  else request.reply_data(result.value());
}
void Dispatcher::listxattr(Request request, std::uint64_t inode, std::size_t size) {
  auto result = impl_->model->listxattr(inode);
  if (!result) { request.reply_error(result.error().number); return; }
  if (size == 0) request.reply_size(result.value().size());
  else if (size < result.value().size()) request.reply_error(ERANGE);
  else request.reply_data(result.value());
}
void Dispatcher::removexattr(Request request, std::uint64_t inode,
                             std::string_view name) {
  auto result = impl_->model->removexattr(inode, name);
  if (!result) request.reply_error(result.error().number); else request.reply_empty();
}
void Dispatcher::statfs(Request request) {
  auto result = impl_->model->statfs();
  if (!result) request.reply_error(result.error().number);
  else request.reply_statfs(result.value());
}

void Dispatcher::fallocate(Request request, std::uint64_t inode,
    std::uint64_t handle, int mode, std::uint64_t offset, std::uint64_t length) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) { request.reply_error(EBADF); return; }
  std::lock_guard operation(opened->mutex);
  auto result = impl_->model->fallocate(opened->model_token, mode, offset, length);
  if (!result) request.reply_error(result.error().number); else request.reply_empty();
}
void Dispatcher::seek(Request request, std::uint64_t inode, std::uint64_t handle,
                      std::uint64_t offset, int whence) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) { request.reply_error(EBADF); return; }
  std::lock_guard operation(opened->mutex);
  auto result = impl_->model->seek(opened->model_token, offset, whence);
  if (!result) request.reply_error(result.error().number); else request.reply_seek(result.value());
}
void Dispatcher::get_lock(Request request, std::uint64_t inode,
                          std::uint64_t handle, const ModelLock& lock) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) { request.reply_error(EBADF); return; }
  auto result = impl_->model->get_lock(opened->model_token, lock);
  if (!result) request.reply_error(result.error().number); else request.reply_lock(result.value());
}
void Dispatcher::set_lock(Request request, std::uint64_t inode,
                          std::uint64_t handle, const ModelLock& lock, bool wait) {
  auto opened = impl_->find_handle(handle, inode);
  if (!opened) { request.reply_error(EBADF); return; }
  const auto error = impl_->model->set_lock(opened->model_token, lock, wait);
  if (error) request.reply_error(error.number); else request.reply_empty();
}

std::shared_ptr<InodeCache> Dispatcher::cache() const noexcept {
  return impl_->cache;
}

std::size_t Dispatcher::open_handles() const noexcept {
  std::lock_guard lock(impl_->handles_mutex);
  return impl_->handles.size();
}

std::string_view describe_open_error(int number) noexcept {
  switch (number) {
    case EINVAL:
      return "invalid access mode or O_TRUNC without write access";
    case ENOTDIR:
      return "O_DIRECTORY requested for a regular inode";
    case EOPNOTSUPP:
      return "creation, direct, path-only, temporary, or unknown open flag";
    case EWOULDBLOCK:
      return "nonblocking writer conflicts with the exclusive writer";
    case EBUSY:
      return "exclusive writer is already open";
    default:
      return "model or filesystem error";
  }
}

}  // namespace harnessfs::client::core
