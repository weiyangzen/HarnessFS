#pragma once

#include "memory_budget.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::daemon::queues {

struct BufferPoolConfig {
  std::size_t slab_size{};
  std::size_t slab_count{};
};

class BufferPool;

class SlabHandle final {
 public:
  SlabHandle() noexcept = default;
  SlabHandle(BufferPool* pool, std::size_t index,
             std::span<std::uint8_t> view) noexcept;
  ~SlabHandle();

  SlabHandle(const SlabHandle&) = delete;
  SlabHandle& operator=(const SlabHandle&) = delete;
  SlabHandle(SlabHandle&& other) noexcept;
  SlabHandle& operator=(SlabHandle&& other) noexcept;

  void release() noexcept;

  [[nodiscard]] bool valid() const noexcept { return pool_ != nullptr; }
  [[nodiscard]] std::size_t index() const noexcept { return index_; }
  [[nodiscard]] std::span<std::uint8_t> data() noexcept { return view_; }
  [[nodiscard]] std::span<const std::uint8_t> data() const noexcept {
    return view_;
  }

 private:
  BufferPool* pool_{nullptr};
  std::size_t index_{0};
  std::span<std::uint8_t> view_{};
};

// Pre-allocated contiguous slab pool governed by MemoryBudget.
// Zero dynamic allocation happens during acquire() or release().
class BufferPool final {
 public:
  [[nodiscard]] static std::unique_ptr<BufferPool> create(
      BufferPoolConfig config, MemoryBudget& memory_budget,
      ServiceErrc* err_out = nullptr);

  ~BufferPool();

  BufferPool(const BufferPool&) = delete;
  BufferPool& operator=(const BufferPool&) = delete;

  [[nodiscard]] std::optional<SlabHandle> acquire(
      ServiceErrc* err_out = nullptr) noexcept;

  [[nodiscard]] std::size_t slab_size() const noexcept { return slab_size_; }
  [[nodiscard]] std::size_t slab_count() const noexcept { return slab_count_; }
  [[nodiscard]] std::size_t total_bytes() const noexcept {
    return slab_size_ * slab_count_;
  }
  [[nodiscard]] std::size_t available_slabs() const noexcept;
  [[nodiscard]] std::size_t in_use_slabs() const noexcept;
  [[nodiscard]] std::uint64_t exhaustion_count() const noexcept;

 private:
  friend class SlabHandle;

  BufferPool(std::size_t slab_size, std::size_t slab_count,
             MemoryBudget& memory_budget,
             std::vector<std::uint8_t> arena,
             std::vector<std::size_t> free_indices,
             std::vector<bool> in_use) noexcept;

  void release_slab(std::size_t index) noexcept;

  std::size_t slab_size_{0};
  std::size_t slab_count_{0};
  MemoryBudget& memory_budget_;
  std::vector<std::uint8_t> arena_;
  mutable std::mutex mutex_;
  std::vector<std::size_t> free_indices_;
  std::vector<bool> in_use_;
  std::uint64_t exhaustion_count_{0};
};

}  // namespace harnessfs::daemon::queues
