#include "harnessfs/platform/crypto/crc32c.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#define HFS_CRC32C_ARMV8_BACKEND 1
#define HFS_CRC32C_ARMV8_TARGET
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
#include <arm_acle.h>
#define HFS_CRC32C_ARMV8_BACKEND 1
#define HFS_CRC32C_ARMV8_TARGET __attribute__((target("+crc")))
#if defined(__linux__)
#include <sys/auxv.h>
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1UL << 7)
#endif
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#endif
#else
#define HFS_CRC32C_ARMV8_BACKEND 0
#endif

#if defined(__x86_64__) && defined(__SSE4_2__)
#define HFS_CRC32C_SSE42_BACKEND 1
#define HFS_CRC32C_SSE42_TARGET
#elif defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#define HFS_CRC32C_SSE42_BACKEND 1
#define HFS_CRC32C_SSE42_TARGET __attribute__((target("sse4.2")))
#else
#define HFS_CRC32C_SSE42_BACKEND 0
#endif

namespace harnessfs::platform::crypto {
namespace {

constexpr std::uint32_t kCrc32cPoly = 0x82f6'3b78U;

struct Slicing8Tables {
  std::array<std::array<std::uint32_t, 256>, 8> t{};
};

constexpr Slicing8Tables build_slicing8_tables() noexcept {
  Slicing8Tables tables{};
  for (std::uint32_t i = 0; i < 256; ++i) {
    std::uint32_t c = i;
    for (int k = 0; k < 8; ++k) {
      c = (c & 1U) ? ((c >> 1U) ^ kCrc32cPoly) : (c >> 1U);
    }
    tables.t[0][i] = c;
  }
  for (std::size_t s = 1; s < 8; ++s) {
    for (std::uint32_t i = 0; i < 256; ++i) {
      const std::uint32_t prev = tables.t[s - 1][i];
      tables.t[s][i] = (prev >> 8U) ^ tables.t[0][prev & 0xffU];
    }
  }
  return tables;
}

inline constexpr Slicing8Tables kTables = build_slicing8_tables();

[[nodiscard]] inline std::uint64_t load_le64(const Byte* p) noexcept {
  std::uint64_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

[[maybe_unused]] [[nodiscard]] inline std::uint32_t load_le32(
    const Byte* p) noexcept {
  std::uint32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

std::uint32_t gf2_matrix_times(const std::uint32_t* mat, std::uint32_t vec) noexcept {
  std::uint32_t sum = 0;
  for (; vec != 0U; vec >>= 1U, ++mat) {
    if ((vec & 1U) != 0U) sum ^= *mat;
  }
  return sum;
}

void gf2_matrix_square(std::uint32_t* sq, const std::uint32_t* mat) noexcept {
  for (int n = 0; n < 32; ++n) sq[n] = gf2_matrix_times(mat, mat[n]);
}

std::uint32_t gf2_shift(std::uint32_t crc, std::size_t len2) noexcept {
  if (len2 == 0) return crc;
  std::uint32_t even[32]{}, odd[32]{};
  odd[0] = kCrc32cPoly;
  for (int n = 1; n < 32; ++n) odd[n] = 1U << (n - 1);
  gf2_matrix_square(even, odd);
  gf2_matrix_square(odd, even);
  do {
    gf2_matrix_square(even, odd);
    if ((len2 & 1U) != 0U) crc = gf2_matrix_times(even, crc);
    if ((len2 >>= 1U) == 0U) break;
    gf2_matrix_square(odd, even);
    if ((len2 & 1U) != 0U) crc = gf2_matrix_times(odd, crc);
    len2 >>= 1U;
  } while (len2 != 0U);
  return crc;
}

[[maybe_unused]] std::uint32_t crc32c_raw_slicing8(
    std::uint32_t crc, const Byte* p, std::size_t len) noexcept {
  while (len >= 8) {
    const std::uint64_t word = load_le64(p);
    crc ^= static_cast<std::uint32_t>(word);
    const std::uint32_t hi = static_cast<std::uint32_t>(word >> 32U);
    crc = kTables.t[7][crc & 0xffU] ^ kTables.t[6][(crc >> 8U) & 0xffU] ^
          kTables.t[5][(crc >> 16U) & 0xffU] ^
          kTables.t[4][(crc >> 24U) & 0xffU] ^
          kTables.t[3][hi & 0xffU] ^ kTables.t[2][(hi >> 8U) & 0xffU] ^
          kTables.t[1][(hi >> 16U) & 0xffU] ^
          kTables.t[0][(hi >> 24U) & 0xffU];
    p += 8;
    len -= 8;
  }
  while (len > 0) {
    crc = (crc >> 8U) ^ kTables.t[0][(crc ^ *p) & 0xffU];
    ++p;
    --len;
  }
  return crc;
}

#if HFS_CRC32C_ARMV8_BACKEND
inline bool has_armv8_crc32() noexcept {
#if defined(__ARM_FEATURE_CRC32)
  return true;
#elif defined(__linux__)
  static const bool kSupported =
      (getauxval(AT_HWCAP) & HWCAP_CRC32) != 0UL;
  return kSupported;
#elif defined(__APPLE__)
  static const bool kSupported = []() noexcept {
    int val = 0;
    std::size_t len = sizeof(val);
    return sysctlbyname("hw.optional.armv8_crc32", &val, &len, nullptr, 0) ==
               0 &&
           val != 0;
  }();
  return kSupported;
#else
  return false;
#endif
}

HFS_CRC32C_ARMV8_TARGET
std::uint32_t crc32c_raw_armv8(std::uint32_t crc, const Byte* p,
                               std::size_t len) noexcept {
  constexpr std::size_t kParallelThreshold = 768;
  if (len >= kParallelThreshold) {
    const std::size_t blocks = len / 24, stride = blocks * 8;
    const Byte *p0 = p, *p1 = p + stride, *p2 = p + 2 * stride;
    std::uint32_t c0 = crc, c1 = 0U, c2 = 0U;
    for (std::size_t i = 0; i < blocks; ++i, p0 += 8, p1 += 8, p2 += 8) {
      c0 = __crc32cd(c0, load_le64(p0));
      c1 = __crc32cd(c1, load_le64(p1));
      c2 = __crc32cd(c2, load_le64(p2));
    }
    crc = gf2_shift(gf2_shift(c0, stride) ^ c1, stride) ^ c2;
    p += 3 * stride;
    len -= 3 * stride;
  }
  while (len >= 8) { crc = __crc32cd(crc, load_le64(p)); p += 8; len -= 8; }
  if (len >= 4) { crc = __crc32cw(crc, load_le32(p)); p += 4; len -= 4; }
  while (len > 0) { crc = __crc32cb(crc, *p++); --len; }
  return crc;
}
#endif

#if HFS_CRC32C_SSE42_BACKEND
inline bool has_sse42_crc32() noexcept {
#if defined(__SSE4_2__)
  return true;
#else
  static const bool kSupported = (__builtin_cpu_supports("sse4.2") != 0);
  return kSupported;
#endif
}

HFS_CRC32C_SSE42_TARGET inline std::uint64_t sse42_crc64(
    std::uint64_t c, std::uint64_t v) noexcept {
  return static_cast<std::uint64_t>(__builtin_ia32_crc32di(
      static_cast<unsigned long long>(c), static_cast<unsigned long long>(v)));
}

HFS_CRC32C_SSE42_TARGET
std::uint32_t crc32c_raw_sse42(std::uint32_t crc, const Byte* p,
                               std::size_t len) noexcept {
  constexpr std::size_t kParallelThreshold = 768;
  std::uint64_t c = crc;
  if (len >= kParallelThreshold) {
    const std::size_t blocks = len / 24;
    const std::size_t stride = blocks * 8;
    const Byte *p0 = p, *p1 = p + stride, *p2 = p + 2 * stride;
    std::uint64_t c0 = c, c1 = 0ULL, c2 = 0ULL;
    for (std::size_t i = 0; i < blocks; ++i, p0 += 8, p1 += 8, p2 += 8) {
      c0 = sse42_crc64(c0, load_le64(p0));
      c1 = sse42_crc64(c1, load_le64(p1));
      c2 = sse42_crc64(c2, load_le64(p2));
    }
    const std::uint32_t c01 = gf2_shift(static_cast<std::uint32_t>(c0), stride) ^
                              static_cast<std::uint32_t>(c1);
    c = gf2_shift(c01, stride) ^ static_cast<std::uint32_t>(c2);
    p += 3 * stride;
    len -= 3 * stride;
  }
  while (len >= 8) {
    c = sse42_crc64(c, load_le64(p));
    p += 8;
    len -= 8;
  }
  std::uint32_t c32 = static_cast<std::uint32_t>(c);
  if (len >= 4) {
    c32 = __builtin_ia32_crc32si(c32, load_le32(p));
    p += 4;
    len -= 4;
  }
  while (len > 0) {
    c32 = __builtin_ia32_crc32qi(c32, *p++);
    --len;
  }
  return c32;
}
#endif

}  // namespace

std::uint32_t crc32c_extend(std::uint32_t initial_crc,
                            std::span<const Byte> data) noexcept {
  if (data.empty()) {
    return initial_crc;
  }
  const std::uint32_t raw = ~initial_crc;
#if HFS_CRC32C_ARMV8_BACKEND
  if (has_armv8_crc32()) {
    return ~crc32c_raw_armv8(raw, data.data(), data.size());
  }
#elif HFS_CRC32C_SSE42_BACKEND
  if (has_sse42_crc32()) {
    return ~crc32c_raw_sse42(raw, data.data(), data.size());
  }
#endif
  return ~crc32c_raw_slicing8(raw, data.data(), data.size());
}

std::uint32_t crc32c(std::span<const Byte> data) noexcept {
  return crc32c_extend(0U, data);
}

std::uint32_t crc32c_combine(std::uint32_t crc1, std::uint32_t crc2,
                             std::size_t len2) noexcept {
  return gf2_shift(crc1, len2) ^ crc2;
}

const char* crc32c_backend_name() noexcept {
#if HFS_CRC32C_ARMV8_BACKEND
  if (has_armv8_crc32()) {
    return "armv8-crc32";
  }
#elif HFS_CRC32C_SSE42_BACKEND
  if (has_sse42_crc32()) {
    return "x86-sse4.2";
  }
#endif
  return "portable-slicing8";
}

}  // namespace harnessfs::platform::crypto
