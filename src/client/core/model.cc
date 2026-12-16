#include <harnessfs/client/core/core.hpp>

#include <algorithm>
#include <cerrno>
#include <condition_variable>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>

namespace harnessfs::client::core {
namespace {

constexpr std::size_t kMaximumMemoryFileSize = 128U * 1024U * 1024U;

bool wants_write(int flags) {
  const int access = flags & O_ACCMODE;
  return access == O_WRONLY || access == O_RDWR;
}

bool wants_read(int flags) {
  const int access = flags & O_ACCMODE;
  return access == O_RDONLY || access == O_RDWR;
}

}  // namespace

struct MemoryFileModel::Impl {
  struct File {
    Inode inode;
    Bytes contents;
    std::optional<std::uint64_t> writer;
  };
  struct OpenFile {
    std::uint64_t inode{};
    int flags{};
    Bytes view;
    Inode attributes;
    bool dirty{};
  };

  Result<Inode> publish(OpenFile& opened) {
    auto found = files.find(opened.inode);
    if (found == files.end()) return Result<Inode>::failure(ESTALE);
    if (!opened.dirty) {
      opened.attributes = found->second.inode;
      return Result<Inode>::success(opened.attributes);
    }
    if (found->second.inode.data_generation ==
        std::numeric_limits<std::uint64_t>::max()) {
      return Result<Inode>::failure(EOVERFLOW);
    }
    found->second.contents = opened.view;
    ++found->second.inode.data_generation;
    found->second.inode.size = found->second.contents.size();
    opened.attributes = found->second.inode;
    opened.dirty = false;
    return Result<Inode>::success(opened.attributes);
  }

  mutable std::shared_mutex mutex;
  std::condition_variable_any writer_released;
  std::unordered_map<std::uint64_t, File> files;
  std::map<std::pair<std::uint64_t, std::string>, std::uint64_t> dentries;
  std::unordered_map<std::uint64_t, OpenFile> handles;
  std::uint64_t next_token{1};
};

MemoryFileModel::MemoryFileModel() : impl_(std::make_unique<Impl>()) {
  Inode root{1, 1, 1, 0, static_cast<std::uint32_t>(S_IFDIR | 0755), 0, 0};
  impl_->files.emplace(root.number, Impl::File{root, {}, {}});
}
MemoryFileModel::~MemoryFileModel() = default;
MemoryFileModel::MemoryFileModel(MemoryFileModel&&) noexcept = default;
MemoryFileModel& MemoryFileModel::operator=(MemoryFileModel&&) noexcept = default;

Error MemoryFileModel::add_regular_file(std::uint64_t parent,
                                        std::string_view name, Inode inode,
                                        std::span<const std::byte> contents) {
  if (inode.number == 0 || inode.generation == 0 ||
      inode.data_generation == 0 || !S_ISREG(inode.mode) ||
      contents.size() > kMaximumMemoryFileSize || name.empty() ||
      name.size() > 255 || name.find('/') != std::string_view::npos ||
      name.find('\0') != std::string_view::npos) {
    return {EINVAL};
  }
  std::unique_lock lock(impl_->mutex);
  const auto directory = impl_->files.find(parent);
  if (directory == impl_->files.end()) return {ENOENT};
  if (!S_ISDIR(directory->second.inode.mode)) return {ENOTDIR};
  if (impl_->files.contains(inode.number)) return {EEXIST};
  const auto key = std::pair{parent, std::string(name)};
  if (impl_->dentries.contains(key)) return {EEXIST};
  inode.size = contents.size();
  impl_->files.emplace(inode.number,
                       Impl::File{inode, Bytes(contents.begin(), contents.end()), {}});
  impl_->dentries.emplace(key, inode.number);
  return {};
}

Result<Inode> MemoryFileModel::lookup(std::uint64_t parent,
                                      std::string_view name) {
  if (name.empty() || name.size() > 255 ||
      name.find('/') != std::string_view::npos ||
      name.find('\0') != std::string_view::npos) {
    return Result<Inode>::failure(EINVAL);
  }
  std::shared_lock lock(impl_->mutex);
  const auto directory = impl_->files.find(parent);
  if (directory == impl_->files.end()) return Result<Inode>::failure(ENOENT);
  if (!S_ISDIR(directory->second.inode.mode)) {
    return Result<Inode>::failure(ENOTDIR);
  }
  const auto entry = impl_->dentries.find({parent, std::string(name)});
  if (entry == impl_->dentries.end()) return Result<Inode>::failure(ENOENT);
  const auto inode = impl_->files.find(entry->second);
  if (inode == impl_->files.end()) return Result<Inode>::failure(ESTALE);
  return Result<Inode>::success(inode->second.inode);
}

Result<Inode> MemoryFileModel::getattr(std::uint64_t inode) {
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->files.find(inode);
  if (found == impl_->files.end()) return Result<Inode>::failure(ENOENT);
  return Result<Inode>::success(found->second.inode);
}

Result<ModelOpen> MemoryFileModel::open(std::uint64_t inode,
                                        std::uint64_t generation, int flags) {
  std::unique_lock lock(impl_->mutex);
  auto found = impl_->files.find(inode);
  if (found == impl_->files.end()) return Result<ModelOpen>::failure(ENOENT);
  if (found->second.inode.generation != generation) {
    return Result<ModelOpen>::failure(ESTALE);
  }
  if (!S_ISREG(found->second.inode.mode)) {
    return Result<ModelOpen>::failure(EISDIR);
  }
  const bool writer = wants_write(flags);
  if (writer && found->second.writer.has_value()) {
    if ((flags & O_NONBLOCK) != 0) {
      return Result<ModelOpen>::failure(EWOULDBLOCK);
    }
    impl_->writer_released.wait(lock, [&] {
      const auto current = impl_->files.find(inode);
      return current == impl_->files.end() || !current->second.writer.has_value();
    });
    found = impl_->files.find(inode);
    if (found == impl_->files.end() ||
        found->second.inode.generation != generation) {
      return Result<ModelOpen>::failure(ESTALE);
    }
  }
  if (impl_->next_token == 0) return Result<ModelOpen>::failure(EOVERFLOW);
  const std::uint64_t token = impl_->next_token++;
  Impl::OpenFile opened{inode, flags, found->second.contents, found->second.inode,
                        false};
  if ((flags & O_TRUNC) != 0) {
    if (found->second.inode.data_generation ==
        std::numeric_limits<std::uint64_t>::max()) {
      return Result<ModelOpen>::failure(EOVERFLOW);
    }
    opened.view.clear();
    opened.dirty = true;
    auto published = impl_->publish(opened);
    if (!published) return Result<ModelOpen>::failure(published.error().number);
  }
  impl_->handles.emplace(token, std::move(opened));
  if (writer) found->second.writer = token;
  return Result<ModelOpen>::success({token, found->second.inode});
}

Result<ModelRead> MemoryFileModel::read(std::uint64_t token,
                                        std::uint64_t offset,
                                        std::size_t size) {
  std::shared_lock lock(impl_->mutex);
  auto found = impl_->handles.find(token);
  if (found == impl_->handles.end()) return Result<ModelRead>::failure(EBADF);
  if (!wants_read(found->second.flags)) return Result<ModelRead>::failure(EBADF);
  const auto& source = found->second.view;
  if (offset >= source.size()) {
    return Result<ModelRead>::success({{}, found->second.attributes});
  }
  const std::size_t begin = static_cast<std::size_t>(offset);
  const std::size_t count = std::min(size, source.size() - begin);
  return Result<ModelRead>::success(
      {Bytes(source.begin() + static_cast<std::ptrdiff_t>(begin),
             source.begin() + static_cast<std::ptrdiff_t>(begin + count)),
       found->second.attributes});
}

Result<ModelWrite> MemoryFileModel::write(std::uint64_t token,
                                          std::uint64_t offset,
                                          std::span<const std::byte> data,
                                          bool append, bool synchronous) {
  std::unique_lock lock(impl_->mutex);
  auto found = impl_->handles.find(token);
  if (found == impl_->handles.end()) return Result<ModelWrite>::failure(EBADF);
  auto& opened = found->second;
  if (!wants_write(opened.flags)) return Result<ModelWrite>::failure(EBADF);
  const std::uint64_t position = append ? opened.view.size() : offset;
  if (position > kMaximumMemoryFileSize ||
      data.size() > kMaximumMemoryFileSize - static_cast<std::size_t>(position)) {
    return Result<ModelWrite>::failure(EFBIG);
  }
  auto file = impl_->files.find(opened.inode);
  if (file == impl_->files.end()) return Result<ModelWrite>::failure(ESTALE);
  if (!data.empty() && !opened.dirty &&
      file->second.inode.data_generation ==
          std::numeric_limits<std::uint64_t>::max()) {
    return Result<ModelWrite>::failure(EOVERFLOW);
  }
  const std::size_t begin = static_cast<std::size_t>(position);
  if (opened.view.size() < begin) opened.view.resize(begin);
  if (opened.view.size() < begin + data.size()) opened.view.resize(begin + data.size());
  std::copy(data.begin(), data.end(), opened.view.begin() +
                                           static_cast<std::ptrdiff_t>(begin));
  opened.dirty = opened.dirty || !data.empty();
  opened.attributes.size = opened.view.size();
  bool published = false;
  if (synchronous && opened.dirty) {
    auto result = impl_->publish(opened);
    if (!result) return Result<ModelWrite>::failure(result.error().number);
    published = true;
  }
  return Result<ModelWrite>::success({data.size(), opened.attributes, published});
}

Result<Inode> MemoryFileModel::flush(std::uint64_t token, bool /*data_only*/) {
  std::unique_lock lock(impl_->mutex);
  auto found = impl_->handles.find(token);
  if (found == impl_->handles.end()) return Result<Inode>::failure(EBADF);
  return impl_->publish(found->second);
}

Result<Inode> MemoryFileModel::close(std::uint64_t token) {
  std::unique_lock lock(impl_->mutex);
  auto found = impl_->handles.find(token);
  if (found == impl_->handles.end()) return Result<Inode>::failure(EBADF);
  auto published = impl_->publish(found->second);
  if (!published) return published;
  auto file = impl_->files.find(found->second.inode);
  if (file != impl_->files.end() && file->second.writer == token) {
    file->second.writer.reset();
  }
  impl_->handles.erase(found);
  lock.unlock();
  impl_->writer_released.notify_all();
  return published;
}

Result<ModelDirectory> MemoryFileModel::directory(std::uint64_t inode) {
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->files.find(inode);
  if (found == impl_->files.end()) return Result<ModelDirectory>::failure(ENOENT);
  if (!S_ISDIR(found->second.inode.mode)) {
    return Result<ModelDirectory>::failure(ENOTDIR);
  }
  ModelDirectory dir{inode, found->second.inode.generation, {}};
  for (auto it = impl_->dentries.lower_bound({inode, std::string{}});
       it != impl_->dentries.end() && it->first.first == inode; ++it) {
    const auto child = impl_->files.find(it->second);
    if (child != impl_->files.end()) {
      dir.entries.push_back({it->first.second, child->second.inode});
    }
  }
  return Result<ModelDirectory>::success(std::move(dir));
}

}  // namespace harnessfs::client::core
