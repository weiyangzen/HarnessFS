#include <array>
#include <bit>
#include <cstdint>
#include <iostream>
#include <span>

namespace {

consteval std::uint32_t build_fingerprint() {
  constexpr std::array bytes{'H', 'a', 'r', 'n', 'e', 's', 's', 'F', 'S'};
  std::uint32_t value = 2'166'136'261U;
  for (const auto byte : std::span{bytes}) {
    value ^= static_cast<std::uint8_t>(byte);
    value *= 16'777'619U;
  }
  return value;
}

static_assert(sizeof(std::uint32_t) == 4);
static_assert(std::endian::native == std::endian::little ||
              std::endian::native == std::endian::big);

}  // namespace

int main() {
  constexpr auto fingerprint = build_fingerprint();
  if (fingerprint != 1'007'960'812U) {
    return 1;
  }
  std::cout << "HarnessFS C++20 build smoke: ok\n";
  return 0;
}
