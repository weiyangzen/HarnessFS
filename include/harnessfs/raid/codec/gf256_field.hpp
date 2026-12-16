#pragma once

#include <harnessfs/platform/ports/w6/product_erasure_codec_port.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::raid::codec {

using Byte = format::Byte;
using Bytes = format::Bytes;

inline constexpr std::uint16_t kGf256Poly =
    platform::ports::w6::kGf256IrreduciblePoly;  // 0x011D
inline constexpr Byte kGf256Alpha =
    platform::ports::w6::kGf256PrimitiveAlpha;   // 0x02
inline constexpr std::uint16_t kGf256GroupOrder = 255U;
inline constexpr std::uint16_t kMaxRaid5DataSymbols = 255U;
inline constexpr std::uint16_t kMaxRaid6DataSymbols = 254U;

struct Gf256LookupTables {
  std::array<Byte, 512> exp{};
  std::array<Byte, 256> log{};
  std::array<Byte, 256> inv{};
};

consteval Gf256LookupTables build_gf256_lookup_tables() noexcept {
  Gf256LookupTables t{};
  std::uint16_t x = 1U;
  for (std::size_t i = 0U; i < kGf256GroupOrder; ++i) {
    t.exp[i] = static_cast<Byte>(x);
    t.log[x] = static_cast<Byte>(i);
    x = static_cast<std::uint16_t>(x << 1U);
    if ((x & 0x0100U) != 0U) {
      x ^= kGf256Poly;
    }
  }
  for (std::size_t i = kGf256GroupOrder; i < t.exp.size(); ++i) {
    t.exp[i] = t.exp[i - kGf256GroupOrder];
  }
  t.inv[0] = 0U;
  for (std::size_t a = 1U; a < 256U; ++a) {
    t.inv[a] = t.exp[kGf256GroupOrder - t.log[a]];
  }
  return t;
}

inline constexpr Gf256LookupTables kGf256Tables = build_gf256_lookup_tables();
static_assert(kGf256Tables.exp[0] == 0x01U && kGf256Tables.exp[1] == 0x02U);
static_assert(kGf256Tables.exp[8] == 0x1DU && kGf256Tables.exp[255] == 0x01U);

[[nodiscard]] inline constexpr Byte gf256_add(Byte a, Byte b) noexcept {
  return static_cast<Byte>(a ^ b);
}

[[nodiscard]] inline constexpr Byte gf256_exp(std::uint32_t exponent) noexcept {
  return kGf256Tables.exp[exponent % kGf256GroupOrder];
}

[[nodiscard]] inline constexpr Byte gf256_log(Byte non_zero) noexcept {
  return kGf256Tables.log[non_zero];
}

[[nodiscard]] inline constexpr Byte gf256_mul(Byte a, Byte b) noexcept {
  if (a == 0U || b == 0U) {
    return 0U;
  }
  return kGf256Tables.exp[static_cast<std::size_t>(kGf256Tables.log[a]) +
                          static_cast<std::size_t>(kGf256Tables.log[b])];
}

// Bit-by-bit Russian peasant polynomial multiplication modulo 0x11D (reference oracle).
[[nodiscard]] inline constexpr Byte gf256_mul_poly_ref(Byte a, Byte b) noexcept {
  std::uint16_t acc = 0U;
  std::uint16_t cur = a;
  std::uint8_t rhs = b;
  for (unsigned bit = 0U; bit != 8U; ++bit) {
    if ((rhs & 0x01U) != 0U) {
      acc ^= cur;
    }
    rhs = static_cast<std::uint8_t>(rhs >> 1U);
    cur = static_cast<std::uint16_t>(cur << 1U);
    if ((cur & 0x0100U) != 0U) {
      cur ^= kGf256Poly;
    }
  }
  return static_cast<Byte>(acc & 0xFFU);
}

[[nodiscard]] inline constexpr std::optional<Byte> gf256_inv(Byte a) noexcept {
  if (a == 0U) {
    return std::nullopt;
  }
  return kGf256Tables.inv[a];
}

[[nodiscard]] inline constexpr std::optional<Byte> gf256_div(Byte a,
                                                             Byte b) noexcept {
  if (b == 0U) {
    return std::nullopt;
  }
  if (a == 0U) {
    return Byte{0U};
  }
  return gf256_mul(a, kGf256Tables.inv[b]);
}

[[nodiscard]] inline constexpr Byte gf256_pow(Byte base,
                                              std::uint32_t exponent) noexcept {
  if (exponent == 0U) {
    return 1U;
  }
  if (base == 0U) {
    return 0U;
  }
  const std::uint32_t log_b = kGf256Tables.log[base];
  return kGf256Tables.exp[(log_b * (exponent % kGf256GroupOrder)) %
                          kGf256GroupOrder];
}

// Builds the exact 32-byte Intel ISA-L nibble-split table for `coeff`:
//   out_32b[0..15]  = coeff * [0x00 .. 0x0F]  (low nibble)
//   out_32b[16..31] = coeff * [0x00, 0x10 .. 0xF0] (high nibble)
inline constexpr void gf256_init_isal_nibble_table(
    Byte coeff, std::span<Byte, 32> out_32b) noexcept {
  for (unsigned nib = 0U; nib != 16U; ++nib) {
    out_32b[nib] = gf256_mul(coeff, static_cast<Byte>(nib));
    out_32b[16U + nib] =
        gf256_mul(coeff, static_cast<Byte>(nib << 4U));
  }
}

// Deterministic pivoted Gaussian elimination determinant over GF(2^8) 0x11D.
[[nodiscard]] inline Byte gf256_determinant(
    std::vector<std::vector<Byte>> matrix) noexcept {
  const std::size_t n = matrix.size();
  if (n == 0U) {
    return 1U;
  }
  for (const auto& row : matrix) {
    if (row.size() != n) {
      return 0U;
    }
  }
  Byte det = 1U;
  for (std::size_t col = 0U; col != n; ++col) {
    std::size_t piv = n;
    for (std::size_t r = col; r != n; ++r) {
      if (matrix[r][col] != 0U) {
        piv = r;
        break;
      }
    }
    if (piv == n) {
      return 0U;
    }
    if (piv != col) {
      std::swap(matrix[col], matrix[piv]);
    }
    const Byte piv_val = matrix[col][col];
    det = gf256_mul(det, piv_val);
    const Byte inv_piv = kGf256Tables.inv[piv_val];
    for (std::size_t r = col + 1U; r != n; ++r) {
      if (matrix[r][col] != 0U) {
        const Byte factor = gf256_mul(matrix[r][col], inv_piv);
        for (std::size_t c = col; c != n; ++c) {
          matrix[r][c] ^= gf256_mul(factor, matrix[col][c]);
        }
      }
    }
  }
  return det;
}

}  // namespace harnessfs::raid::codec
