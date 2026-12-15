#pragma once

#include "bounded_budget.hpp"
#include "memory_budget.hpp"

#include <cstddef>
#include <mutex>
#include <optional>

namespace harnessfs::daemon::queues {

class BoundedQueueBudget;

class QueueReservation final {
 public:
  QueueReservation() noexcept = default;
  QueueReservation(BoundedQueueBudget* budget, std::size_t bytes) noexcept;
  ~QueueReservation();

  QueueReservation(const QueueReservation&) = delete;
  QueueReservation& operator=(const QueueReservation&) = delete;
  QueueReservation(QueueReservation&& other) noexcept;
  QueueReservation& operator=(QueueReservation&& other) noexcept;

  void release() noexcept;
  [[nodiscard]] bool active() const noexcept { return queue_ != nullptr; }
  [[nodiscard]] std::size_t bytes() const noexcept { return bytes_; }

 private:
  BoundedQueueBudget* queue_{nullptr};
  std::size_t bytes_{0};
};

// Thread-safe bounded queue budget extending BoundedBudget with optional
// MemoryBudget backing and ServiceErrc::overloaded admission failures.
class BoundedQueueBudget final {
 public:
  explicit BoundedQueueBudget(Limits limits,
                              MemoryBudget* memory_budget = nullptr) noexcept;

  BoundedQueueBudget(const BoundedQueueBudget&) = delete;
  BoundedQueueBudget& operator=(const BoundedQueueBudget&) = delete;

  [[nodiscard]] ServiceErrc try_reserve(std::size_t bytes) noexcept;
  void release(std::size_t bytes) noexcept;
  [[nodiscard]] std::optional<QueueReservation> try_reserve_guard(
      std::size_t bytes, ServiceErrc* err_out = nullptr) noexcept;

  [[nodiscard]] std::size_t items() const noexcept;
  [[nodiscard]] std::size_t bytes() const noexcept;
  [[nodiscard]] Limits limits() const noexcept;
  [[nodiscard]] std::uint64_t overload_rejections() const noexcept;

 private:
  mutable std::mutex mutex_;
  BoundedBudget budget_;
  MemoryBudget* memory_budget_{nullptr};
  std::uint64_t overload_rejections_{0};
};

}  // namespace harnessfs::daemon::queues
