#include "buffer_pool.hpp"

#include <cassert>
#include <limits>
#include <utility>

namespace harnessfs::daemon::queues {

SlabHandle::SlabHandle(BufferPool* pool, std::size_t index,
                       std::span<std::uint8_t> view) noexcept
    : pool_(pool), index_(index), view_(view) {}

SlabHandle::~SlabHandle() { release(); }

SlabHandle::SlabHandle(SlabHandle&& other) noexcept
    : pool_(other.pool_), index_(other.index_), view_(other.view_) {
  other.pool_ = nullptr;
  other.index_ = 0;
  other.view_ = {};
}

SlabHandle& SlabHandle::operator=(SlabHandle&& other) noexcept {
  if (this != &other) {
    release();
    pool_ = other.pool_;
    index_ = other.index_;
    view_ = other.view_;
    other.pool_ = nullptr;
    other.index_ = 0;
    other.view_ = {};
  }
  return *this;
}

void SlabHandle::release() noexcept {
  if (pool_ != nullptr) {
    pool_->release_slab(index_);
    pool_ = nullptr;
    index_ = 0;
    view_ = {};
  }
}

BufferPool::BufferPool(std::size_t slab_size, std::size_t slab_count,
                       MemoryBudget& memory_budget,
                       std::vector<std::uint8_t> arena,
                       std::vector<std::size_t> free_indices,
                       std::vector<bool> in_use) noexcept
    : slab_size_(slab_size),
      slab_count_(slab_count),
      memory_budget_(memory_budget),
      arena_(std::move(arena)),
      free_indices_(std::move(free_indices)),
      in_use_(std::move(in_use)) {}

BufferPool::~BufferPool() { memory_budget_.release(total_bytes()); }

std::unique_ptr<BufferPool> BufferPool::create(BufferPoolConfig config,
                                               MemoryBudget& memory_budget,
                                               ServiceErrc* err_out) {
  if (config.slab_size == 0 || config.slab_count == 0 ||
      config.slab_size >
          std::numeric_limits<std::size_t>::max() / config.slab_count) {
    if (err_out != nullptr) {
      *err_out = ServiceErrc::invalid_argument;
    }
    return nullptr;
  }
  const std::size_t total_bytes = config.slab_size * config.slab_count;
  ServiceErrc mem_err = ServiceErrc::none;
  auto mem_guard = memory_budget.try_reserve_guard(total_bytes, &mem_err);
  if (!mem_guard.has_value()) {
    if (err_out != nullptr) {
      *err_out = mem_err;
    }
    return nullptr;
  }

  std::vector<std::uint8_t> arena(total_bytes, 0);
  std::vector<std::size_t> free_indices;
  free_indices.reserve(config.slab_count);
  for (std::size_t i = config.slab_count; i != 0; --i) {
    free_indices.push_back(i - 1);
  }
  std::vector<bool> in_use(config.slab_count, false);
  auto pool = std::unique_ptr<BufferPool>(
      new BufferPool(config.slab_size, config.slab_count, memory_budget,
                     std::move(arena), std::move(free_indices),
                     std::move(in_use)));
  mem_guard->disarm();
  if (err_out != nullptr) {
    *err_out = ServiceErrc::none;
  }
  return pool;
}

std::optional<SlabHandle> BufferPool::acquire(ServiceErrc* err_out) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  if (free_indices_.empty()) {
    ++exhaustion_count_;
    if (err_out != nullptr) {
      *err_out = ServiceErrc::overloaded;
    }
    return std::nullopt;
  }
  const std::size_t idx = free_indices_.back();
  free_indices_.pop_back();
  assert(!in_use_[idx]);
  in_use_[idx] = true;
  if (err_out != nullptr) {
    *err_out = ServiceErrc::none;
  }
  return SlabHandle(
      this, idx,
      std::span<std::uint8_t>(arena_.data() + idx * slab_size_, slab_size_));
}

void BufferPool::release_slab(std::size_t index) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  assert(index < slab_count_ && in_use_[index]);
  in_use_[index] = false;
  free_indices_.push_back(index);
}

std::size_t BufferPool::available_slabs() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return free_indices_.size();
}

std::size_t BufferPool::in_use_slabs() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return slab_count_ - free_indices_.size();
}

std::uint64_t BufferPool::exhaustion_count() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return exhaustion_count_;
}

}  // namespace harnessfs::daemon::queues
