#include "memory_budget.hpp"

#include <cassert>

namespace harnessfs::daemon::queues {

MemoryReservation::MemoryReservation(MemoryBudget* budget,
                                     std::size_t bytes) noexcept
    : budget_(budget), bytes_(bytes) {}

MemoryReservation::~MemoryReservation() { release(); }

MemoryReservation::MemoryReservation(MemoryReservation&& other) noexcept
    : budget_(other.budget_), bytes_(other.bytes_) {
  other.budget_ = nullptr;
  other.bytes_ = 0;
}

MemoryReservation& MemoryReservation::operator=(
    MemoryReservation&& other) noexcept {
  if (this != &other) {
    release();
    budget_ = other.budget_;
    bytes_ = other.bytes_;
    other.budget_ = nullptr;
    other.bytes_ = 0;
  }
  return *this;
}

void MemoryReservation::release() noexcept {
  if (budget_ != nullptr) {
    budget_->release(bytes_);
    budget_ = nullptr;
    bytes_ = 0;
  }
}

MemoryBudget::MemoryBudget(std::size_t limit_bytes) noexcept
    : limit_bytes_(limit_bytes) {}

ServiceErrc MemoryBudget::try_reserve(std::size_t bytes) noexcept {
  if (bytes == 0) {
    return ServiceErrc::none;
  }
  std::size_t current = reserved_bytes_.load(std::memory_order_acquire);
  for (;;) {
    if (current > limit_bytes_ || bytes > (limit_bytes_ - current)) {
      overload_rejections_.fetch_add(1, std::memory_order_relaxed);
      return ServiceErrc::overloaded;
    }
    const std::size_t next = current + bytes;
    if (reserved_bytes_.compare_exchange_weak(
            current, next, std::memory_order_acq_rel,
            std::memory_order_acquire)) {
      std::size_t peak = peak_bytes_.load(std::memory_order_relaxed);
      while (next > peak &&
             !peak_bytes_.compare_exchange_weak(peak, next,
                                                std::memory_order_relaxed,
                                                std::memory_order_relaxed)) {
      }
      return ServiceErrc::none;
    }
  }
}

void MemoryBudget::release(std::size_t bytes) noexcept {
  if (bytes == 0) {
    return;
  }
  const std::size_t prev =
      reserved_bytes_.fetch_sub(bytes, std::memory_order_acq_rel);
  assert(prev >= bytes);
  (void)prev;
}

std::optional<MemoryReservation> MemoryBudget::try_reserve_guard(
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
  return MemoryReservation(this, bytes);
}

std::size_t MemoryBudget::limit_bytes() const noexcept { return limit_bytes_; }

std::size_t MemoryBudget::reserved_bytes() const noexcept {
  return reserved_bytes_.load(std::memory_order_acquire);
}

std::size_t MemoryBudget::peak_bytes() const noexcept {
  return peak_bytes_.load(std::memory_order_acquire);
}

platform::ports::Status MemoryBudget::try_reserve_bytes(
    std::size_t bytes) noexcept {
  if (try_reserve(bytes) != ServiceErrc::none) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::overloaded, {}, bytes);
  }
  return platform::ports::Status::success();
}

void MemoryBudget::release_bytes(std::size_t bytes) noexcept { release(bytes); }

std::uint64_t MemoryBudget::overload_rejections() const noexcept {
  return overload_rejections_.load(std::memory_order_relaxed);
}

}  // namespace harnessfs::daemon::queues
