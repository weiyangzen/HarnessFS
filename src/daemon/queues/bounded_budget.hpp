#pragma once

#include <cstddef>

namespace harnessfs::daemon::queues {

struct Limits {
  std::size_t maximum_items{};
  std::size_t maximum_bytes{};
};

enum class ReserveErrc {
  none = 0,
  item_limit,
  byte_limit,
};

// Allocation-free accounting used before a bounded queue takes ownership.
class BoundedBudget {
 public:
  explicit BoundedBudget(Limits limits) noexcept;

  [[nodiscard]] ReserveErrc check(std::size_t bytes) const noexcept;
  void reserve(std::size_t bytes) noexcept;
  void release(std::size_t bytes) noexcept;

  [[nodiscard]] std::size_t items() const noexcept;
  [[nodiscard]] std::size_t bytes() const noexcept;
  [[nodiscard]] Limits limits() const noexcept;

 private:
  Limits limits_;
  std::size_t items_{};
  std::size_t bytes_{};
};

}  // namespace harnessfs::daemon::queues
