#pragma once

#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace harnessfs::daemon::queues {

enum class ServiceErrc : std::uint8_t {
  none = 0,
  overloaded,
  invalid_argument,
  item_limit,
  byte_limit,
  memory_limit,
  priority_throttled,
  pool_exhausted,
};

[[nodiscard]] constexpr std::string_view to_string(ServiceErrc code) noexcept {
  switch (code) {
    case ServiceErrc::none:
      return "none";
    case ServiceErrc::overloaded:
      return "overloaded";
    case ServiceErrc::invalid_argument:
      return "invalid_argument";
    case ServiceErrc::item_limit:
      return "item_limit";
    case ServiceErrc::byte_limit:
      return "byte_limit";
    case ServiceErrc::memory_limit:
      return "memory_limit";
    case ServiceErrc::priority_throttled:
      return "priority_throttled";
    case ServiceErrc::pool_exhausted:
      return "pool_exhausted";
  }
  return "unknown";
}

class MemoryBudget;

class MemoryReservation final {
 public:
  MemoryReservation() noexcept = default;
  MemoryReservation(MemoryBudget* budget, std::size_t bytes) noexcept;
  ~MemoryReservation();

  MemoryReservation(const MemoryReservation&) = delete;
  MemoryReservation& operator=(const MemoryReservation&) = delete;
  MemoryReservation(MemoryReservation&& other) noexcept;
  MemoryReservation& operator=(MemoryReservation&& other) noexcept;

  void release() noexcept;
  void disarm() noexcept {
    budget_ = nullptr;
    bytes_ = 0;
  }
  [[nodiscard]] bool active() const noexcept { return budget_ != nullptr; }
  [[nodiscard]] std::size_t bytes() const noexcept { return bytes_; }

 private:
  MemoryBudget* budget_{nullptr};
  std::size_t bytes_{0};
};

// Process-wide atomic memory ceiling. Rejects reservations with
// ServiceErrc::overloaded BEFORE any heap allocation occurs.
class MemoryBudget final : public platform::ports::MemoryBudgetPort {
 public:
  explicit MemoryBudget(std::size_t limit_bytes) noexcept;

  MemoryBudget(const MemoryBudget&) = delete;
  MemoryBudget& operator=(const MemoryBudget&) = delete;

  [[nodiscard]] ServiceErrc try_reserve(std::size_t bytes) noexcept;
  void release(std::size_t bytes) noexcept;
  [[nodiscard]] std::optional<MemoryReservation> try_reserve_guard(
      std::size_t bytes, ServiceErrc* err_out = nullptr) noexcept;

  // MemoryBudgetPort interface
  [[nodiscard]] std::size_t limit_bytes() const noexcept override;
  [[nodiscard]] std::size_t reserved_bytes() const noexcept override;
  [[nodiscard]] std::size_t peak_bytes() const noexcept override;
  [[nodiscard]] platform::ports::Status try_reserve_bytes(
      std::size_t bytes) noexcept override;
  void release_bytes(std::size_t bytes) noexcept override;

  [[nodiscard]] std::uint64_t overload_rejections() const noexcept;

 private:
  std::size_t limit_bytes_{0};
  std::atomic<std::size_t> reserved_bytes_{0};
  std::atomic<std::size_t> peak_bytes_{0};
  std::atomic<std::uint64_t> overload_rejections_{0};
};

}  // namespace harnessfs::daemon::queues
