#include <harnessfs/namespace/handles/handles.hpp>

#include <cerrno>
#include <map>
#include <mutex>
#include <utility>

namespace harnessfs::namespace_handles {
namespace {

template <class T>
namespace_core::Result<T> failure(int error) {
  return namespace_core::Result<T>::failure(error);
}

void put_u64(EncodedHandle& bytes, std::size_t offset, std::uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    bytes[offset++] = static_cast<std::byte>(value >> shift);
  }
}

std::uint64_t get_u64(const EncodedHandle& bytes, std::size_t offset) {
  std::uint64_t value{};
  for (int index = 0; index < 8; ++index) {
    value = (value << 8U) |
            std::to_integer<std::uint8_t>(bytes[offset++]);
  }
  return value;
}

}  // namespace

bool valid_cluster_id(ClusterId cluster) noexcept {
  for (const std::uint8_t byte : cluster.bytes) {
    if (byte != 0) return true;
  }
  return false;
}

bool structurally_valid(FileHandle handle) noexcept {
  return valid_cluster_id(handle.cluster) && handle.inode != 0 &&
         handle.generation != 0;
}

EncodedHandle encode(FileHandle handle) noexcept {
  EncodedHandle bytes{};
  for (std::size_t index = 0; index < handle.cluster.bytes.size(); ++index) {
    bytes[index] = static_cast<std::byte>(handle.cluster.bytes[index]);
  }
  put_u64(bytes, 16, handle.inode);
  put_u64(bytes, 24, handle.generation);
  return bytes;
}

namespace_core::Result<FileHandle> decode(const EncodedHandle& bytes) {
  FileHandle handle;
  for (std::size_t index = 0; index < handle.cluster.bytes.size(); ++index) {
    handle.cluster.bytes[index] = std::to_integer<std::uint8_t>(bytes[index]);
  }
  handle.inode = get_u64(bytes, 16);
  handle.generation = get_u64(bytes, 24);
  if (!structurally_valid(handle)) return failure<FileHandle>(EINVAL);
  return namespace_core::Result<FileHandle>::success(handle);
}

struct HandleTable::Impl {
  struct Incarnation {
    std::uint64_t generation{};
    HandleKind kind{HandleKind::regular};
    bool live{};
  };

  explicit Impl(ClusterId value) : cluster(value) {}

  mutable std::mutex mutex;
  ClusterId cluster{};
  std::map<std::uint64_t, Incarnation> inodes;
  std::size_t live{};
};

namespace_core::Result<std::shared_ptr<HandleTable>> HandleTable::create(
    ClusterId cluster) {
  if (!valid_cluster_id(cluster)) {
    return failure<std::shared_ptr<HandleTable>>(EINVAL);
  }
  return namespace_core::Result<std::shared_ptr<HandleTable>>::success(
      std::shared_ptr<HandleTable>(
          new HandleTable(std::make_unique<Impl>(cluster))));
}

HandleTable::HandleTable(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
HandleTable::~HandleTable() = default;

ClusterId HandleTable::cluster() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->cluster;
}

namespace_core::Result<FileHandle> HandleTable::publish(
    std::uint64_t inode, std::uint64_t generation, HandleKind kind) {
  if (inode == 0 || generation == 0 ||
      static_cast<std::uint8_t>(kind) >
          static_cast<std::uint8_t>(HandleKind::symlink)) {
    return failure<FileHandle>(EINVAL);
  }
  std::lock_guard lock(impl_->mutex);
  auto found = impl_->inodes.find(inode);
  if (found != impl_->inodes.end()) {
    if (generation < found->second.generation) {
      return failure<FileHandle>(ESTALE);
    }
    if (generation == found->second.generation) {
      if (!found->second.live) return failure<FileHandle>(ESTALE);
      if (found->second.kind != kind) return failure<FileHandle>(EPROTOTYPE);
      return namespace_core::Result<FileHandle>::success(
          {impl_->cluster, inode, generation});
    }
    if (found->second.live) --impl_->live;
    found->second = {generation, kind, true};
  } else {
    impl_->inodes.emplace(inode, Impl::Incarnation{generation, kind, true});
  }
  ++impl_->live;
  return namespace_core::Result<FileHandle>::success(
      {impl_->cluster, inode, generation});
}

namespace_core::Result<ResolvedHandle> HandleTable::resolve(
    FileHandle handle) const {
  if (!structurally_valid(handle)) return failure<ResolvedHandle>(EINVAL);
  std::lock_guard lock(impl_->mutex);
  if (handle.cluster != impl_->cluster) return failure<ResolvedHandle>(ESTALE);
  const auto found = impl_->inodes.find(handle.inode);
  if (found == impl_->inodes.end() || !found->second.live ||
      found->second.generation != handle.generation) {
    return failure<ResolvedHandle>(ESTALE);
  }
  return namespace_core::Result<ResolvedHandle>::success(
      {handle, found->second.kind});
}

int HandleTable::retire(FileHandle handle) {
  if (!structurally_valid(handle)) return EINVAL;
  std::lock_guard lock(impl_->mutex);
  if (handle.cluster != impl_->cluster) return ESTALE;
  const auto found = impl_->inodes.find(handle.inode);
  if (found == impl_->inodes.end() || !found->second.live ||
      found->second.generation != handle.generation) {
    return ESTALE;
  }
  found->second.live = false;
  --impl_->live;
  return 0;
}

int HandleTable::rotate_cluster(ClusterId replacement) {
  if (!valid_cluster_id(replacement)) return EINVAL;
  std::lock_guard lock(impl_->mutex);
  if (replacement == impl_->cluster) return 0;
  impl_->cluster = replacement;
  impl_->inodes.clear();
  impl_->live = 0;
  return 0;
}

std::size_t HandleTable::live_count() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->live;
}

}  // namespace harnessfs::namespace_handles
