#include "internal.hpp"

#include <algorithm>
#include <array>

namespace harnessfs::codec::detail {

Byte gf_multiply(Byte left, Byte right) noexcept {
  Byte product = 0;
  while (right != 0) {
    if ((right & 1U) != 0) {
      product ^= left;
    }
    const bool carry = (left & 0x80U) != 0;
    left = static_cast<Byte>(left << 1U);
    if (carry) {
      // x^8 = x^4 + x^3 + x^2 + 1 modulo 0x11d.
      left ^= 0x1dU;
    }
    right = static_cast<Byte>(right >> 1U);
  }
  return product;
}

Byte gf_inverse(Byte value) noexcept {
  if (value == 0) {
    return 0;
  }
  Byte result = 1;
  Byte power = value;
  unsigned exponent = 254;
  while (exponent != 0) {
    if ((exponent & 1U) != 0) {
      result = gf_multiply(result, power);
    }
    power = gf_multiply(power, power);
    exponent >>= 1U;
  }
  return result;
}

bool invert_matrix(std::span<const Byte> input, std::size_t size,
                   std::span<Byte> output) noexcept {
  if (size == 0 || size > kMaximumShards || input.size() != size * size ||
      output.size() != size * size) {
    return false;
  }

  std::array<Byte, kMaximumShards * kMaximumShards * 2> augmented{};
  const std::size_t width = size * 2;
  for (std::size_t row = 0; row != size; ++row) {
    for (std::size_t column = 0; column != size; ++column) {
      augmented[row * width + column] = input[row * size + column];
    }
    augmented[row * width + size + row] = 1;
  }

  for (std::size_t pivot = 0; pivot != size; ++pivot) {
    std::size_t selected = pivot;
    while (selected != size && augmented[selected * width + pivot] == 0) {
      ++selected;
    }
    if (selected == size) {
      return false;
    }
    if (selected != pivot) {
      for (std::size_t column = 0; column != width; ++column) {
        std::swap(augmented[pivot * width + column],
                  augmented[selected * width + column]);
      }
    }

    const Byte scale = gf_inverse(augmented[pivot * width + pivot]);
    for (std::size_t column = 0; column != width; ++column) {
      augmented[pivot * width + column] =
          gf_multiply(augmented[pivot * width + column], scale);
    }

    for (std::size_t row = 0; row != size; ++row) {
      if (row == pivot) {
        continue;
      }
      const Byte factor = augmented[row * width + pivot];
      if (factor == 0) {
        continue;
      }
      for (std::size_t column = 0; column != width; ++column) {
        augmented[row * width + column] ^=
            gf_multiply(factor, augmented[pivot * width + column]);
      }
    }
  }

  for (std::size_t row = 0; row != size; ++row) {
    std::copy_n(augmented.begin() + static_cast<std::ptrdiff_t>(row * width + size),
                size, output.begin() + static_cast<std::ptrdiff_t>(row * size));
  }
  return true;
}

std::vector<Shard> apply_portable(std::span<const Shard> inputs,
                                  std::span<const Byte> coefficients,
                                  std::size_t output_rows,
                                  std::size_t shard_size) {
  const std::size_t columns = inputs.size();
  std::vector<Shard> outputs(output_rows, Shard(shard_size, 0));
  for (std::size_t row = 0; row != output_rows; ++row) {
    for (std::size_t column = 0; column != columns; ++column) {
      const Byte coefficient = coefficients[row * columns + column];
      for (std::size_t offset = 0; offset != shard_size; ++offset) {
        outputs[row][offset] ^=
            gf_multiply(coefficient, inputs[column][offset]);
      }
    }
  }
  return outputs;
}

}  // namespace harnessfs::codec::detail
