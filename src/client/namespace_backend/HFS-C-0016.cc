#include <harnessfs/namespace/core/client_backend.hpp>

#include <cerrno>
#include <map>
#include <mutex>

#include <fcntl.h>

namespace harnessfs::namespace_core {
namespace {

client::core::Inode client_inode(const Inode& inode) {
  return {inode.handle.inode, inode.handle.generation, inode.data_generation,
          inode.size, inode.mode, inode.uid, inode.gid};
}

template <class T>
client::core::Result<T> failure(int error) {
  return client::core::Result<T>::failure(error);
}

}  // namespace

struct NamespaceBackend::Impl {
  struct Opened {
    InodeHandle inode{};
  };

  std::shared_ptr<MvccNamespace> metadata;
  std::mutex mutex;
  std::map<std::uint64_t, Opened> opened;
  std::uint64_t next_token{1};
};

NamespaceBackend::NamespaceBackend(std::shared_ptr<MvccNamespace> metadata)
    : impl_(std::make_unique<Impl>()) {
  impl_->metadata = std::move(metadata);
}

NamespaceBackend::~NamespaceBackend() = default;

client::core::Result<client::core::Inode> NamespaceBackend::lookup(
    std::uint64_t parent, std::string_view name) {
  if (!impl_->metadata) return failure<client::core::Inode>(ENODEV);
  auto parent_inode = impl_->metadata->getattr(parent);
  if (!parent_inode) return failure<client::core::Inode>(parent_inode.error());
  auto result = impl_->metadata->lookup(parent_inode.value().inode.handle, name);
  if (!result) return failure<client::core::Inode>(result.error());
  return client::core::Result<client::core::Inode>::success(
      client_inode(result.value().inode));
}

client::core::Result<client::core::Inode> NamespaceBackend::getattr(
    std::uint64_t inode) {
  if (!impl_->metadata) return failure<client::core::Inode>(ENODEV);
  auto result = impl_->metadata->getattr(inode);
  if (!result) return failure<client::core::Inode>(result.error());
  return client::core::Result<client::core::Inode>::success(
      client_inode(result.value().inode));
}

client::core::Result<client::core::ModelOpen> NamespaceBackend::open(
    std::uint64_t inode, std::uint64_t generation, int flags) {
  if (!impl_->metadata) return failure<client::core::ModelOpen>(ENODEV);
  if ((flags & O_ACCMODE) != O_RDONLY) {
    return failure<client::core::ModelOpen>(EROFS);
  }
  auto result = impl_->metadata->getattr(InodeHandle{inode, generation});
  if (!result) return failure<client::core::ModelOpen>(result.error());
  if (result.value().inode.kind != InodeKind::regular) {
    return failure<client::core::ModelOpen>(EISDIR);
  }
  std::lock_guard lock(impl_->mutex);
  if (impl_->next_token == 0) {
    return failure<client::core::ModelOpen>(EOVERFLOW);
  }
  const std::uint64_t token = impl_->next_token++;
  impl_->opened.emplace(token, Impl::Opened{result.value().inode.handle});
  return client::core::Result<client::core::ModelOpen>::success(
      {token, client_inode(result.value().inode)});
}

client::core::Result<client::core::ModelRead> NamespaceBackend::read(
    std::uint64_t token, std::uint64_t offset, std::size_t size) {
  (void)offset;
  (void)size;
  InodeHandle handle;
  {
    std::lock_guard lock(impl_->mutex);
    const auto found = impl_->opened.find(token);
    if (found == impl_->opened.end()) {
      return failure<client::core::ModelRead>(EBADF);
    }
    handle = found->second.inode;
  }
  auto result = impl_->metadata->getattr(handle);
  if (!result) return failure<client::core::ModelRead>(result.error());
  return client::core::Result<client::core::ModelRead>::success(
      {{}, client_inode(result.value().inode)});
}

client::core::Result<client::core::ModelWrite> NamespaceBackend::write(
    std::uint64_t token, std::uint64_t offset,
    std::span<const std::byte> data, bool append, bool synchronous) {
  (void)token;
  (void)offset;
  (void)data;
  (void)append;
  (void)synchronous;
  return failure<client::core::ModelWrite>(EROFS);
}

client::core::Result<client::core::Inode> NamespaceBackend::flush(
    std::uint64_t token, bool data_only) {
  (void)data_only;
  InodeHandle handle;
  {
    std::lock_guard lock(impl_->mutex);
    const auto found = impl_->opened.find(token);
    if (found == impl_->opened.end()) {
      return failure<client::core::Inode>(EBADF);
    }
    handle = found->second.inode;
  }
  auto result = impl_->metadata->getattr(handle);
  if (!result) return failure<client::core::Inode>(result.error());
  return client::core::Result<client::core::Inode>::success(
      client_inode(result.value().inode));
}

client::core::Result<client::core::Inode> NamespaceBackend::close(
    std::uint64_t token) {
  InodeHandle handle;
  {
    std::lock_guard lock(impl_->mutex);
    const auto found = impl_->opened.find(token);
    if (found == impl_->opened.end()) {
      return failure<client::core::Inode>(EBADF);
    }
    handle = found->second.inode;
    impl_->opened.erase(found);
  }
  auto result = impl_->metadata->getattr(handle);
  if (!result) return failure<client::core::Inode>(result.error());
  return client::core::Result<client::core::Inode>::success(
      client_inode(result.value().inode));
}

}  // namespace harnessfs::namespace_core
