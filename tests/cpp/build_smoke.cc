#include <array>
#include <bit>
#include <cstdint>
#include <span>

namespace {

consteval std::uint32_t fingerprint(std::span<const char> bytes) {
  std::uint32_t value = 2'166'136'261U;
  for (const auto byte : bytes) {
    value ^= static_cast<std::uint8_t>(byte);
    value *= 16'777'619U;
  }
  return value;
}

}  // namespace

int main() {
  constexpr std::array input{'H', 'a', 'r', 'n', 'e', 's', 's', 'F', 'S'};
  static_assert(fingerprint(input) == 1'007'960'812U);
  static_assert(std::endian::native == std::endian::little ||
                std::endian::native == std::endian::big);
  return fingerprint(input) == 1'007'960'812U ? 0 : 1;
}
