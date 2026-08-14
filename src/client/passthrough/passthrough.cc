#include "passthrough.hpp"

#include <algorithm>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <tuple>
#include <utility>

namespace harnessfs::client::passthrough {
namespace {

bool valid(GenerationKey key) noexcept {
  return key.inode != 0 && key.generation != 0 && key.data_generation != 0;
}

struct KeyLess {
  bool operator()(GenerationKey left, GenerationKey right) const noexcept {
    return std::tuple{left.inode, left.generation, left.data_generation} <
           std::tuple{right.inode, right.generation, right.data_generation};
  }
};

bool newer_or_equal(GenerationKey left, GenerationKey right) noexcept {
  if (left.inode != right.inode) return false;
  return left.generation > right.generation ||
         (left.generation == right.generation &&
          left.data_generation >= right.data_generation);
}

}  // namespace

bool ImmutableGeneration::eligible() const noexcept {
  return valid(key) && complete && immutable &&
         materialization == Materialization::local_nvme;
}

struct GenerationStore::Impl {
  mutable std::mutex mutex;
  std::map<GenerationKey, std::shared_ptr<const core::Bytes>, KeyLess> images;
  // The newest observed identity fences every older image, including images
  // that have already been revoked from `images`.
  std::map<std::uint64_t, GenerationKey> newest;
};

GenerationStore::GenerationStore() : impl_(std::make_unique<Impl>()) {}
GenerationStore::~GenerationStore() = default;
GenerationStore::GenerationStore(GenerationStore&&) noexcept = default;
GenerationStore& GenerationStore::operator=(GenerationStore&&) noexcept =
    default;

core::Error GenerationStore::publish(ImmutableGeneration generation) {
  if (!generation.eligible()) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  const auto latest = impl_->newest.find(generation.key.inode);
  if (latest != impl_->newest.end() &&
      !newer_or_equal(generation.key, latest->second)) {
    return {ESTALE};
  }
  const auto found = impl_->images.find(generation.key);
  auto image = std::make_shared<const core::Bytes>(std::move(generation.bytes));
  if (found != impl_->images.end()) {
    if (*found->second != *image) return {EEXIST};
    return {};
  }
  impl_->images.emplace(generation.key, std::move(image));
  if (latest == impl_->newest.end() ||
      newer_or_equal(generation.key, latest->second)) {
    impl_->newest.insert_or_assign(generation.key.inode, generation.key);
  }
  return {};
}

core::Result<ImmutableGeneration> GenerationStore::find(GenerationKey key) const {
  if (!valid(key)) return core::Result<ImmutableGeneration>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->images.find(key);
  if (found == impl_->images.end()) return core::Result<ImmutableGeneration>::failure(ENOENT);
  ImmutableGeneration result;
  result.key = key;
  result.bytes = *found->second;
  result.complete = true;
  result.immutable = true;
  result.materialization = Materialization::local_nvme;
  return core::Result<ImmutableGeneration>::success(std::move(result));
}

core::Result<core::Bytes> GenerationStore::read(GenerationKey key,
                                                std::uint64_t offset,
                                                std::size_t size) const {
  if (!valid(key)) return core::Result<core::Bytes>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->images.find(key);
  if (found == impl_->images.end()) return core::Result<core::Bytes>::failure(ESTALE);
  const auto& image = *found->second;
  if (offset >= image.size() || size == 0) {
    return core::Result<core::Bytes>::success({});
  }
  const auto begin = static_cast<std::size_t>(offset);
  const auto count = std::min(size, image.size() - begin);
  return core::Result<core::Bytes>::success(
      {image.begin() + static_cast<std::ptrdiff_t>(begin),
       image.begin() + static_cast<std::ptrdiff_t>(begin + count)});
}

core::Error GenerationStore::revoke(GenerationKey key) {
  if (!valid(key)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  impl_->images.erase(key);
  return {};
}

core::Error GenerationStore::generation_changed(std::uint64_t inode,
                                                GenerationKey current) {
  if (inode == 0 || current.inode != inode || !valid(current)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  auto latest = impl_->newest.find(inode);
  if (latest != impl_->newest.end() && !newer_or_equal(current, latest->second)) {
    return {ESTALE};
  }
  for (auto it = impl_->images.begin(); it != impl_->images.end();) {
    if (it->first.inode == inode && it->first != current) {
      it = impl_->images.erase(it);
    } else {
      ++it;
    }
  }
  impl_->newest.insert_or_assign(inode, current);
  return {};
}

void GenerationStore::clear() noexcept {
  std::lock_guard lock(impl_->mutex);
  impl_->images.clear();
}

std::size_t GenerationStore::size() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->images.size();
}

ImmutableGeneration make_generation(GenerationKey key,
                                    std::span<const std::byte> bytes,
                                    bool complete, bool immutable,
                                    Materialization materialization) {
  ImmutableGeneration result;
  result.key = key;
  result.bytes.assign(bytes.begin(), bytes.end());
  result.complete = complete;
  result.immutable = immutable;
  result.materialization = materialization;
  return result;
}

}  // namespace harnessfs::client::passthrough
