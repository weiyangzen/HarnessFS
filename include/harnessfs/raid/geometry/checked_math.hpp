#pragma once

#include <cstdint>
#include <limits>
#include <numeric>
#include <optional>

namespace harnessfs::raid::geometry {

struct ExactRatioU64 {
  std::uint64_t num{0};
  std::uint64_t den{1};

  [[nodiscard]] static constexpr std::optional<ExactRatioU64> make_reduced(
      std::uint64_t numerator, std::uint64_t denominator) noexcept {
    if (denominator == 0U) {
      return std::nullopt;
    }
    if (numerator == 0U) {
      return ExactRatioU64{0U, 1U};
    }
    const std::uint64_t g = std::gcd(numerator, denominator);
    return ExactRatioU64{numerator / g, denominator / g};
  }

  [[nodiscard]] constexpr double to_double() const noexcept {
    return den == 0U ? 0.0 : static_cast<double>(num) / static_cast<double>(den);
  }

  friend constexpr bool operator==(const ExactRatioU64&,
                                   const ExactRatioU64&) = default;
};

[[nodiscard]] inline constexpr bool is_power_of_two_u64(
    std::uint64_t value) noexcept {
  return value > 0U && (value & (value - 1U)) == 0U;
}

[[nodiscard]] inline constexpr std::optional<std::uint8_t> exact_log2_u64(
    std::uint64_t value) noexcept {
  if (!is_power_of_two_u64(value)) {
    return std::nullopt;
  }
  std::uint8_t shift = 0U;
  while ((value >> shift) > 1U) {
    ++shift;
  }
  return shift;
}

[[nodiscard]] inline constexpr std::optional<std::uint32_t> checked_add_u32(
    std::uint32_t a, std::uint32_t b) noexcept {
  if (a > std::numeric_limits<std::uint32_t>::max() - b) {
    return std::nullopt;
  }
  return a + b;
}

[[nodiscard]] inline constexpr std::optional<std::uint32_t> checked_mul_u32(
    std::uint32_t a, std::uint32_t b) noexcept {
  if (a == 0U || b == 0U) {
    return 0U;
  }
  if (a > std::numeric_limits<std::uint32_t>::max() / b) {
    return std::nullopt;
  }
  return a * b;
}

[[nodiscard]] inline constexpr std::optional<std::uint64_t> checked_add_u64(
    std::uint64_t a, std::uint64_t b) noexcept {
  if (a > std::numeric_limits<std::uint64_t>::max() - b) {
    return std::nullopt;
  }
  return a + b;
}

[[nodiscard]] inline constexpr std::optional<std::uint64_t> checked_mul_u64(
    std::uint64_t a, std::uint64_t b) noexcept {
  if (a == 0U || b == 0U) {
    return 0U;
  }
#if defined(__SIZEOF_INT128__)
  __extension__ using Uint128 = unsigned __int128;
  const Uint128 prod = static_cast<Uint128>(a) * static_cast<Uint128>(b);
  if (prod > static_cast<Uint128>(std::numeric_limits<std::uint64_t>::max())) {
    return std::nullopt;
  }
  return static_cast<std::uint64_t>(prod);
#else
  if (a > std::numeric_limits<std::uint64_t>::max() / b) {
    return std::nullopt;
  }
  return a * b;
#endif
}

#if defined(__SIZEOF_INT128__)
__extension__ using WideU128 = unsigned __int128;

[[nodiscard]] inline constexpr std::optional<WideU128> checked_add_u128(
    WideU128 a, WideU128 b) noexcept {
  const WideU128 max_v = ~static_cast<WideU128>(0);
  if (a > max_v - b) {
    return std::nullopt;
  }
  return a + b;
}

[[nodiscard]] inline constexpr std::optional<WideU128> checked_mul_u128(
    WideU128 a, WideU128 b) noexcept {
  if (a == 0U || b == 0U) {
    return static_cast<WideU128>(0);
  }
  const WideU128 max_v = ~static_cast<WideU128>(0);
  if (a > max_v / b) {
    return std::nullopt;
  }
  return a * b;
}
#endif

// Overflow-free exact integer ceiling division ceil(numerator / denominator)
// for arbitrary uint64_t values (immune to numerator + denominator - 1 wrap).
[[nodiscard]] inline constexpr std::optional<std::uint64_t>
checked_ceil_div_u64(std::uint64_t numerator,
                     std::uint64_t denominator) noexcept {
  if (denominator == 0U) {
    return std::nullopt;
  }
  if (numerator == 0U) {
    return 0ULL;
  }
  return ((numerator - 1ULL) / denominator) + 1ULL;
}

// Computes exact migration headroom C_target = ceil_div(L, D_t * B_shard) * N_t * B_shard
// using checked 64/128-bit integer arithmetic (never floating-point ceil).
[[nodiscard]] inline constexpr std::optional<std::uint64_t>
checked_target_headroom_bytes(std::uint64_t logical_bytes,
                              std::uint32_t target_data_positions,
                              std::uint32_t target_total_positions,
                              std::uint32_t shard_bytes) noexcept {
  const auto stripe_data =
      checked_mul_u64(target_data_positions, shard_bytes);
  const auto stripe_raw =
      checked_mul_u64(target_total_positions, shard_bytes);
  if (!stripe_data || !stripe_raw || *stripe_data == 0U) {
    return std::nullopt;
  }
  const auto stripes_t = checked_ceil_div_u64(logical_bytes, *stripe_data);
  if (!stripes_t) {
    return std::nullopt;
  }
  return checked_mul_u64(*stripes_t, *stripe_raw);
}

}  // namespace harnessfs::raid::geometry
