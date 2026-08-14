#include "bounded_budget.hpp"

#include <cassert>

namespace harnessfs::daemon::queues {

BoundedBudget::BoundedBudget(Limits limits) noexcept : limits_(limits) {}

ReserveErrc BoundedBudget::check(std::size_t bytes) const noexcept {
  if (items_ >= limits_.maximum_items) {
    return ReserveErrc::item_limit;
  }
  if (bytes > limits_.maximum_bytes - bytes_) {
    return ReserveErrc::byte_limit;
  }
  return ReserveErrc::none;
}

void BoundedBudget::reserve(std::size_t bytes) noexcept {
  assert(check(bytes) == ReserveErrc::none);
  ++items_;
  bytes_ += bytes;
}

void BoundedBudget::release(std::size_t bytes) noexcept {
  assert(items_ != 0 && bytes <= bytes_);
  --items_;
  bytes_ -= bytes;
}

std::size_t BoundedBudget::items() const noexcept { return items_; }

std::size_t BoundedBudget::bytes() const noexcept { return bytes_; }

Limits BoundedBudget::limits() const noexcept { return limits_; }

}  // namespace harnessfs::daemon::queues
