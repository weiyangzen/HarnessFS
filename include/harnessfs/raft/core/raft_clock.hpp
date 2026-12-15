#pragma once

#include <cstdint>
#include <ctime>
#include <functional>

namespace harnessfs::raft::core {

inline constexpr std::uint64_t kHeartbeatIntervalNs = 100'000'000ULL;
inline constexpr std::uint64_t kElectionTimeoutMinNs = 500'000'000ULL;
inline constexpr std::uint64_t kElectionTimeoutMaxNs = 1'000'000'000ULL;
inline constexpr std::uint64_t kMaxLeaderLeaseNs = 350'000'000ULL;
inline constexpr std::uint64_t kSuspendPauseThresholdNs = 100'000'000ULL;

using ClockFn = std::function<std::uint64_t()>;

[[nodiscard]] inline std::uint64_t boottime_now_ns() noexcept {
  struct timespec ts{};
#if defined(__linux__)
  if (::clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
    return 0;
  }
#elif defined(__APPLE__)
  if (::clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
    return 0;
  }
#else
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
#endif
  return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000ULL +
         static_cast<std::uint64_t>(ts.tv_nsec);
}

}  // namespace harnessfs::raft::core