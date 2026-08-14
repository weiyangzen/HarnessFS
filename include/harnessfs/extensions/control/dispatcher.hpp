#pragma once

#include <harnessfs/extensions/control/extension.h>
#include <harnessfs/placement/planner.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::extensions::control {

enum class ResultSource : std::uint8_t { community = 1, extension = 2 };

enum class FallbackReason : std::uint8_t {
  none = 0,
  absent,
  quarantined,
  input_too_large,
  failed,
  malformed,
  over_budget,
  slow,
};

struct QueueItem {
  std::uint64_t ticket{};
  std::uint64_t enqueue_sequence{};
  std::uint64_t fencing_epoch{};
  std::uint32_t credit_cost{};
  bool cancelled{};
};

struct ScheduleDecision {
  hfs_control_schedule_outcome_v1 outcome{HFS_CONTROL_SCHEDULE_NO_WORK};
  std::size_t selected_index{};
  std::uint64_t selected_ticket{};
  std::uint64_t selected_enqueue_sequence{};
  ResultSource source{ResultSource::community};
  FallbackReason fallback{FallbackReason::none};

  [[nodiscard]] bool selected() const noexcept {
    return outcome == HFS_CONTROL_SCHEDULE_SELECTED;
  }
};

// Community ordering is the lowest (enqueue_sequence, ticket).  Cancelled and
// stale-fence items are ineligible.  If that first item lacks credit, later
// work cannot bypass it.  The extension can only reproduce this decision.
[[nodiscard]] ScheduleDecision schedule(
    std::span<const QueueItem> queue, std::uint64_t current_fencing_epoch,
    std::uint64_t available_credits) noexcept;

struct PlacementTarget {
  std::uint8_t shard_index{};
  std::string node_identity;
  std::string device_identity;
  friend bool operator==(const PlacementTarget&, const PlacementTarget&) =
      default;
};

struct PlacementDecision {
  bool found{};
  std::uint32_t pg_index{};
  std::uint64_t shard_capacity_bytes{};
  std::vector<PlacementTarget> targets;
  ResultSource source{ResultSource::community};
  FallbackReason fallback{FallbackReason::none};
};

// The Community table remains authoritative.  A hook result is used only when
// every byte is identical to the requested Community row.
[[nodiscard]] PlacementDecision lookup_placement(
    const placement::PlacementTable& table, std::uint32_t pg_index,
    std::uint64_t map_generation,
    const std::array<std::uint8_t, 32>& map_identity);

struct Statistics {
  std::uint64_t calls{};
  std::uint64_t accepted{};
  std::uint64_t fallback_absent{};
  std::uint64_t fallback_quarantined{};
  std::uint64_t fallback_input_too_large{};
  std::uint64_t fallback_failed{};
  std::uint64_t fallback_malformed{};
  std::uint64_t fallback_over_budget{};
  std::uint64_t fallback_slow{};
};

// Monotonic process-local counters suitable for the Community metrics bridge.
[[nodiscard]] Statistics statistics() noexcept;

// RAII registration for an item-local in-process extension translation unit.
class Registration {
 public:
  explicit Registration(const hfs_control_extension_v1& extension) noexcept;
  ~Registration();
  Registration(const Registration&) = delete;
  Registration& operator=(const Registration&) = delete;

  [[nodiscard]] hfs_control_extension_status_v1 status() const noexcept;
  [[nodiscard]] bool registered() const noexcept;

 private:
  hfs_control_extension_handle_v1 handle_{};
  hfs_control_extension_status_v1 status_{
      HFS_CONTROL_EXTENSION_INVALID_ARGUMENT};
};

}  // namespace harnessfs::extensions::control
