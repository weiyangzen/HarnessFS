#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace harnessfs::rpc::version {

struct Version {
  std::uint16_t major{};
  std::uint16_t minor{};

  friend constexpr bool operator==(const Version&, const Version&) = default;
};

struct Range {
  Version minimum{};
  Version maximum{};

  friend constexpr bool operator==(const Range&, const Range&) = default;
};

inline constexpr Version kCurrent{1, 1};
inline constexpr Range kSupported{{1, 0}, kCurrent};

enum class NegotiationErrc {
  none = 0,
  invalid_range,
  no_common_version,
};

constexpr std::string_view to_string(NegotiationErrc error) noexcept {
  switch (error) {
    case NegotiationErrc::none:
      return "none";
    case NegotiationErrc::invalid_range:
      return "invalid_range";
    case NegotiationErrc::no_common_version:
      return "no_common_version";
  }
  return "unknown";
}

struct NegotiationResult {
  std::optional<Version> selected;
  NegotiationErrc error{NegotiationErrc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return selected.has_value();
  }
};

[[nodiscard]] bool valid(Range range) noexcept;
[[nodiscard]] bool contains(Range range, Version version) noexcept;
[[nodiscard]] NegotiationResult negotiate(Range local, Range peer) noexcept;

}  // namespace harnessfs::rpc::version
