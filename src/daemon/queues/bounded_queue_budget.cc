#include "bounded_queue_budget.hpp"

namespace harnessfs::daemon::queues {

QueueReservation::QueueReservation(BoundedQueueBudget* budget,
                                   std::size_t bytes) noexcept
    : queue_(budget), bytes_(bytes) {}

QueueReservation::~QueueReservation() { release(); }

QueueReservation::QueueReservation(QueueReservation&& other) noexcept
    : queue_(other.queue_), bytes_(other.bytes_) {
  other.queue_ = nullptr;
  other.bytes_ = 0;
}

QueueReservation& QueueReservation::operator=(
    QueueReservation&& other) noexcept {
  if (this != &other) {
    release();
    queue_ = other.queue_;
    bytes_ = other.bytes_;
    other.queue_ = nullptr;
    other.bytes_ = 0;
  }
  return *this;
}

void QueueReservation::release() noexcept {
  if (queue_ != nullptr) {
    queue_->release(bytes_);
    queue_ = nullptr;
    bytes_ = 0;
  }
}

BoundedQueueBudget::BoundedQueueBudget(Limits limits,
                                       MemoryBudget* memory_budget) noexcept
    : budget_(limits), memory_budget_(memory_budget) {}

ServiceErrc BoundedQueueBudget::try_reserve(std::size_t bytes) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  if (budget_.check(bytes) != ReserveErrc::none) {
    ++overload_rejections_;
    return ServiceErrc::overloaded;
  }
  if (memory_budget_ != nullptr &&
      memory_budget_->try_reserve(bytes) != ServiceErrc::none) {
    ++overload_rejections_;
    return ServiceErrc::overloaded;
  }
  budget_.reserve(bytes);
  return ServiceErrc::none;
}

void BoundedQueueBudget::release(std::size_t bytes) noexcept {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    budget_.release(bytes);
  }
  if (memory_budget_ != nullptr) {
    memory_budget_->release(bytes);
  }
}

std::optional<QueueReservation> BoundedQueueBudget::try_reserve_guard(
    std::size_t bytes, ServiceErrc* err_out) noexcept {
  const ServiceErrc err = try_reserve(bytes);
  if (err != ServiceErrc::none) {
    if (err_out != nullptr) {
      *err_out = err;
    }
    return std::nullopt;
  }
  if (err_out != nullptr) {
    *err_out = ServiceErrc::none;
  }
  return QueueReservation(this, bytes);
}

std::size_t BoundedQueueBudget::items() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return budget_.items();
}

std::size_t BoundedQueueBudget::bytes() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return budget_.bytes();
}

Limits BoundedQueueBudget::limits() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return budget_.limits();
}

std::uint64_t BoundedQueueBudget::overload_rejections() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return overload_rejections_;
}

}  // namespace harnessfs::daemon::queues
