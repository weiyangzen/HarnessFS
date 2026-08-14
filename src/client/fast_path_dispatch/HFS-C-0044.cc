#include "HFS-C-0044.hpp"

#include <limits>

namespace harnessfs::client::fast_path_dispatch::hfs_c_0044 {

std::vector<ScheduledCandidate> schedule(std::size_t candidate_count,
                                         std::size_t attempt_count,
                                         std::size_t baseline_count,
                                         std::uint64_t hedge_delay_us) {
  const auto count = attempt_count < candidate_count ? attempt_count
                                                       : candidate_count;
  std::vector<ScheduledCandidate> result;
  result.reserve(count);
  for (std::size_t index = 0; index != count; ++index) {
    const auto hedge_index =
        index < baseline_count ? 0 : index - baseline_count + 1;
    const auto multiplier = static_cast<std::uint64_t>(hedge_index);
    const auto max = std::numeric_limits<std::uint64_t>::max();
    const auto start = hedge_delay_us != 0 && multiplier > max / hedge_delay_us
                           ? max
                           : multiplier * hedge_delay_us;
    result.push_back({index, start});
  }
  return result;
}

}  // namespace harnessfs::client::fast_path_dispatch::hfs_c_0044
