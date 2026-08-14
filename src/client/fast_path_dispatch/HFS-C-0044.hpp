#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace harnessfs::client::fast_path_dispatch::hfs_c_0044 {

struct ScheduledCandidate {
  std::size_t index{};
  std::uint64_t start_time_us{};
};

// The dispatch layer contains no data or correctness authority. It only
// creates a deterministic, bounded launch schedule for the client coordinator.
[[nodiscard]] std::vector<ScheduledCandidate> schedule(
    std::size_t candidate_count, std::size_t attempt_count,
    std::size_t baseline_count, std::uint64_t hedge_delay_us);

}  // namespace harnessfs::client::fast_path_dispatch::hfs_c_0044
