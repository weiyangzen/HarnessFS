#include <harnessfs/raid/codec/axis_matrix_v22.hpp>

#include <dlfcn.h>

#if defined(HFS_HAS_LIBISAL)
#include <isa-l/erasure_code.h>
#endif

#if defined(__ARM_NEON)
#include <arm_neon.h>
#elif defined(__AVX2__) || defined(__SSSE3__)
#include <immintrin.h>
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <vector>

namespace harnessfs::raid::codec {

namespace {

using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::Status;
using platform::ports::w6::ProductAxisMatrixV22;

using IsalInitTablesFn = void (*)(int, int, unsigned char*, unsigned char*);
using IsalEncodeDataFn = void (*)(int, int, int, unsigned char*,
                                  unsigned char**, unsigned char**);

#if !defined(HFS_HAS_LIBISAL)
template <class Fn>
Fn resolve_dl_symbol(void* handle, const char* sym_name) noexcept {
  void* raw = dlsym(handle, sym_name);
  Fn fn = nullptr;
  static_assert(sizeof(fn) == sizeof(raw));
  std::memcpy(&fn, &raw, sizeof(fn));
  return fn;
}
#endif

struct IsalBridge {
  void* dl_handle{nullptr};
  IsalInitTablesFn init_tables{nullptr};
  IsalEncodeDataFn encode_data{nullptr};

  IsalBridge() noexcept {
#if defined(HFS_HAS_LIBISAL)
    init_tables = &::ec_init_tables;
    encode_data = &::ec_encode_data;
#else
#if defined(__APPLE__)
    for (const char* soname : {"libisal.2.dylib", "libisal.dylib"}) {
      dl_handle = dlopen(soname, RTLD_NOW | RTLD_LOCAL);
      if (dl_handle != nullptr) break;
    }
#else
    dl_handle = dlopen("libisal.so.2", RTLD_NOW | RTLD_LOCAL);
#endif
    if (dl_handle != nullptr) {
      init_tables = resolve_dl_symbol<IsalInitTablesFn>(dl_handle, "ec_init_tables");
      encode_data = resolve_dl_symbol<IsalEncodeDataFn>(dl_handle, "ec_encode_data");
      if (init_tables == nullptr || encode_data == nullptr) {
        init_tables = nullptr;
        encode_data = nullptr;
        dlclose(dl_handle);
        dl_handle = nullptr;
      }
    }
#endif
  }

  [[nodiscard]] bool available() const noexcept {
    return init_tables != nullptr && encode_data != nullptr;
  }
};

const IsalBridge& isal_bridge() noexcept {
  static const IsalBridge bridge;
  return bridge;
}

struct LazyAxisCacheSlot {
  std::once_flag once{};
  CachedAxisTablesV22 entry{};
};

// Fixed 2 x 256 lock-free-after-init cache keyed by (p_i in {1,2}, k_i in [1..255]).
std::array<LazyAxisCacheSlot, 512>& global_axis_cache() noexcept {
  static std::array<LazyAxisCacheSlot, 512> slots{};
  return slots;
}

void init_cached_axis_entry(CachedAxisTablesV22& out, std::uint16_t k_i,
                            std::uint8_t p_i) {
  out.field_id = 1U;
  out.matrix_id = 1U;
  out.k_i = k_i;
  out.p_i = p_i;
  const std::size_t row_bytes = static_cast<std::size_t>(p_i) * k_i;
  const std::size_t tbl_bytes = row_bytes * 32U;
  out.parity_rows.resize(row_bytes, 0U);
  out.isal_gftbls.resize(tbl_bytes, 0U);

  // Row 0 (P): [0x01, 0x01, ..., 0x01]
  for (std::uint16_t col = 0U; col != k_i; ++col) {
    out.parity_rows.data()[col] = 0x01U;
    gf256_init_isal_nibble_table(
        0x01U, std::span<Byte, 32>(out.isal_gftbls.data() + col * 32U, 32U));
  }
  // Row 1 (Q, iff p_i == 2): [alpha^0, alpha^1, ..., alpha^{k_i - 1}]
  if (p_i == 2U) {
    for (std::uint16_t col = 0U; col != k_i; ++col) {
      const Byte coeff = gf256_exp(col);
      out.parity_rows.data()[k_i + col] = coeff;
      gf256_init_isal_nibble_table(
          coeff,
          std::span<Byte, 32>(
              out.isal_gftbls.data() + (static_cast<std::size_t>(k_i) + col) * 32U,
              32U));
    }
  }

  const auto& bridge = isal_bridge();
  if (bridge.available()) {
    AlignedByteBuffer native_tbl(tbl_bytes, 0U);
    bridge.init_tables(static_cast<int>(k_i), static_cast<int>(p_i),
                       out.parity_rows.data(), native_tbl.data());
    out.isal_gftbls = std::move(native_tbl);
    out.initialized_via_native_isal = true;
  }
}

void xor_shards_portable(std::span<const Byte* const> inputs, Byte* out,
                         std::size_t len) noexcept {
  const std::size_t cols = inputs.size();
  if (cols == 0U || len == 0U) return;
  if (cols == 1U) {
    std::memcpy(out, inputs[0], len);
    return;
  }
  std::size_t off = 0U;
  for (; off + sizeof(std::uint64_t) <= len; off += sizeof(std::uint64_t)) {
    std::uint64_t acc = 0ULL;
    for (std::size_t c = 0U; c != cols; ++c) {
      std::uint64_t w = 0ULL;
      std::memcpy(&w, inputs[c] + off, sizeof(w));
      acc ^= w;
    }
    std::memcpy(out + off, &acc, sizeof(acc));
  }
  for (; off != len; ++off) {
    Byte acc = 0U;
    for (std::size_t c = 0U; c != cols; ++c) acc ^= inputs[c][off];
    out[off] = acc;
  }
}

void xor_shards_simd(std::span<const Byte* const> inputs, Byte* out,
                     std::size_t len) noexcept {
  const std::size_t cols = inputs.size();
  if (cols == 0U || len == 0U) return;
  if (cols == 1U) {
    std::memcpy(out, inputs[0], len);
    return;
  }
  std::size_t off = 0U;
#if defined(__ARM_NEON)
  for (; off + 64U <= len; off += 64U) {
    uint8x16_t a0 = vld1q_u8(inputs[0] + off);
    uint8x16_t a1 = vld1q_u8(inputs[0] + off + 16U);
    uint8x16_t a2 = vld1q_u8(inputs[0] + off + 32U);
    uint8x16_t a3 = vld1q_u8(inputs[0] + off + 48U);
    for (std::size_t c = 1U; c != cols; ++c) {
      a0 = veorq_u8(a0, vld1q_u8(inputs[c] + off));
      a1 = veorq_u8(a1, vld1q_u8(inputs[c] + off + 16U));
      a2 = veorq_u8(a2, vld1q_u8(inputs[c] + off + 32U));
      a3 = veorq_u8(a3, vld1q_u8(inputs[c] + off + 48U));
    }
    vst1q_u8(out + off, a0);
    vst1q_u8(out + off + 16U, a1);
    vst1q_u8(out + off + 32U, a2);
    vst1q_u8(out + off + 48U, a3);
  }
  for (; off + 16U <= len; off += 16U) {
    uint8x16_t acc = vld1q_u8(inputs[0] + off);
    for (std::size_t c = 1U; c != cols; ++c)
      acc = veorq_u8(acc, vld1q_u8(inputs[c] + off));
    vst1q_u8(out + off, acc);
  }
#elif defined(__AVX2__)
  for (; off + 64U <= len; off += 64U) {
    __m256i a0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inputs[0] + off));
    __m256i a1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inputs[0] + off + 32U));
    for (std::size_t c = 1U; c != cols; ++c) {
      a0 = _mm256_xor_si256(a0, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inputs[c] + off)));
      a1 = _mm256_xor_si256(a1, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inputs[c] + off + 32U)));
    }
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off), a0);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 32U), a1);
  }
#elif defined(__SSSE3__)
  for (; off + 16U <= len; off += 16U) {
    __m128i acc = _mm_loadu_si128(reinterpret_cast<const __m128i*>(inputs[0] + off));
    for (std::size_t c = 1U; c != cols; ++c)
      acc = _mm_xor_si128(acc, _mm_loadu_si128(reinterpret_cast<const __m128i*>(inputs[c] + off)));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off), acc);
  }
#endif
  for (; off + sizeof(std::uint64_t) <= len; off += sizeof(std::uint64_t)) {
    std::uint64_t acc = 0ULL;
    for (std::size_t c = 0U; c != cols; ++c) {
      std::uint64_t w = 0ULL;
      std::memcpy(&w, inputs[c] + off, sizeof(w));
      acc ^= w;
    }
    std::memcpy(out + off, &acc, sizeof(acc));
  }
  for (; off != len; ++off) {
    Byte acc = 0U;
    for (std::size_t c = 0U; c != cols; ++c) acc ^= inputs[c][off];
    out[off] = acc;
  }
}

void encode_raid6_pq_scalar(const CachedAxisTablesV22& tables,
                            std::span<const Byte* const> inputs, Byte* out_p,
                            Byte* out_q, std::size_t len) noexcept {
  const std::size_t k = tables.k_i;
  const Byte* q_coeffs = tables.parity_rows.data() + k;
  for (std::size_t off = 0U; off != len; ++off) {
    Byte p = inputs[0][off];
    Byte q = inputs[0][off];  // alpha^0 == 0x01
    for (std::size_t c = 1U; c != k; ++c) {
      const Byte v = inputs[c][off];
      p ^= v;
      q ^= gf256_mul(q_coeffs[c], v);
    }
    out_p[off] = p;
    out_q[off] = q;
  }
}

void encode_raid6_pq_nibble_lut(const CachedAxisTablesV22& tables,
                                std::span<const Byte* const> inputs,
                                Byte* out_p, Byte* out_q, std::size_t len,
                                std::size_t start_off = 0U) noexcept {
  const std::size_t k = tables.k_i;
  const Byte* q_tbl_base = tables.isal_gftbls.data() + k * 32U;
  for (std::size_t off = start_off; off != len; ++off) {
    Byte p = inputs[0][off];
    Byte q = inputs[0][off];
    for (std::size_t c = 1U; c != k; ++c) {
      const Byte v = inputs[c][off];
      const Byte* tbl = q_tbl_base + c * 32U;
      p ^= v;
      q ^= static_cast<Byte>(tbl[v & 0x0FU] ^ tbl[16U + ((v >> 4U) & 0x0FU)]);
    }
    out_p[off] = p;
    out_q[off] = q;
  }
}

void encode_raid6_pq_simd(const CachedAxisTablesV22& tables,
                          std::span<const Byte* const> inputs, Byte* out_p,
                          Byte* out_q, std::size_t len) noexcept {
  const std::size_t k = tables.k_i;
  std::size_t off = 0U;
#if defined(__ARM_NEON)
  const Byte* q_tbl_base = tables.isal_gftbls.data() + k * 32U;
  const uint8x16_t mask_0f = vdupq_n_u8(0x0FU);
  for (; off + 64U <= len; off += 64U) {
    uint8x16_t p0 = vld1q_u8(inputs[0] + off);
    uint8x16_t p1 = vld1q_u8(inputs[0] + off + 16U);
    uint8x16_t p2 = vld1q_u8(inputs[0] + off + 32U);
    uint8x16_t p3 = vld1q_u8(inputs[0] + off + 48U);
    uint8x16_t q0 = p0, q1 = p1, q2 = p2, q3 = p3;
    for (std::size_t c = 1U; c != k; ++c) {
      const Byte* tbl = q_tbl_base + c * 32U;
      const uint8x16_t t_lo = vld1q_u8(tbl);
      const uint8x16_t t_hi = vld1q_u8(tbl + 16U);
      const uint8x16_t v0 = vld1q_u8(inputs[c] + off);
      const uint8x16_t v1 = vld1q_u8(inputs[c] + off + 16U);
      const uint8x16_t v2 = vld1q_u8(inputs[c] + off + 32U);
      const uint8x16_t v3 = vld1q_u8(inputs[c] + off + 48U);
      p0 = veorq_u8(p0, v0);
      p1 = veorq_u8(p1, v1);
      p2 = veorq_u8(p2, v2);
      p3 = veorq_u8(p3, v3);
      q0 = veorq_u8(q0, veorq_u8(vqtbl1q_u8(t_lo, vandq_u8(v0, mask_0f)),
                                 vqtbl1q_u8(t_hi, vshrq_n_u8(v0, 4))));
      q1 = veorq_u8(q1, veorq_u8(vqtbl1q_u8(t_lo, vandq_u8(v1, mask_0f)),
                                 vqtbl1q_u8(t_hi, vshrq_n_u8(v1, 4))));
      q2 = veorq_u8(q2, veorq_u8(vqtbl1q_u8(t_lo, vandq_u8(v2, mask_0f)),
                                 vqtbl1q_u8(t_hi, vshrq_n_u8(v2, 4))));
      q3 = veorq_u8(q3, veorq_u8(vqtbl1q_u8(t_lo, vandq_u8(v3, mask_0f)),
                                 vqtbl1q_u8(t_hi, vshrq_n_u8(v3, 4))));
    }
    vst1q_u8(out_p + off, p0);
    vst1q_u8(out_p + off + 16U, p1);
    vst1q_u8(out_p + off + 32U, p2);
    vst1q_u8(out_p + off + 48U, p3);
    vst1q_u8(out_q + off, q0);
    vst1q_u8(out_q + off + 16U, q1);
    vst1q_u8(out_q + off + 32U, q2);
    vst1q_u8(out_q + off + 48U, q3);
  }
  for (; off + 16U <= len; off += 16U) {
    uint8x16_t p0 = vld1q_u8(inputs[0] + off);
    uint8x16_t q0 = p0;
    for (std::size_t c = 1U; c != k; ++c) {
      const Byte* tbl = q_tbl_base + c * 32U;
      const uint8x16_t t_lo = vld1q_u8(tbl);
      const uint8x16_t t_hi = vld1q_u8(tbl + 16U);
      const uint8x16_t v0 = vld1q_u8(inputs[c] + off);
      p0 = veorq_u8(p0, v0);
      q0 = veorq_u8(q0, veorq_u8(vqtbl1q_u8(t_lo, vandq_u8(v0, mask_0f)),
                                 vqtbl1q_u8(t_hi, vshrq_n_u8(v0, 4))));
    }
    vst1q_u8(out_p + off, p0);
    vst1q_u8(out_q + off, q0);
  }
#elif defined(__SSSE3__) || defined(__AVX2__)
  const Byte* q_tbl_base = tables.isal_gftbls.data() + k * 32U;
  const __m128i mask_0f = _mm_set1_epi8(0x0F);
  for (; off + 16U <= len; off += 16U) {
    __m128i p0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(inputs[0] + off));
    __m128i q0 = p0;
    for (std::size_t c = 1U; c != k; ++c) {
      const Byte* tbl = q_tbl_base + c * 32U;
      const __m128i t_lo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl));
      const __m128i t_hi = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl + 16U));
      const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(inputs[c] + off));
      p0 = _mm_xor_si128(p0, v0);
      const __m128i lo = _mm_and_si128(v0, mask_0f);
      const __m128i hi = _mm_and_si128(_mm_srli_epi16(v0, 4), mask_0f);
      q0 = _mm_xor_si128(q0, _mm_xor_si128(_mm_shuffle_epi8(t_lo, lo), _mm_shuffle_epi8(t_hi, hi)));
    }
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_p + off), p0);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out_q + off), q0);
  }
#endif
  if (off < len) {
    encode_raid6_pq_nibble_lut(tables, inputs, out_p, out_q, len, off);
  }
}

// Computes dst[i] ^= (coeff_tbl * src[i]) or dst[i] = (coeff_tbl * src[i]).
void gf256_vect_mul_apply(const Byte* tbl_32b, Byte coeff_scalar,
                          const Byte* src, Byte* dst, std::size_t len,
                          bool accumulate_xor,
                          ProductCodecBackendMode mode) noexcept {
  if (len == 0U) return;
  if (mode == ProductCodecBackendMode::portable_scalar) {
    for (std::size_t i = 0U; i != len; ++i) {
      const Byte prod = gf256_mul(coeff_scalar, src[i]);
      dst[i] = accumulate_xor ? static_cast<Byte>(dst[i] ^ prod) : prod;
    }
    return;
  }
  std::size_t off = 0U;
  if (mode != ProductCodecBackendMode::portable_nibble_lut) {
#if defined(__ARM_NEON)
    const uint8x16_t t_lo = vld1q_u8(tbl_32b);
    const uint8x16_t t_hi = vld1q_u8(tbl_32b + 16U);
    const uint8x16_t mask_0f = vdupq_n_u8(0x0FU);
    for (; off + 16U <= len; off += 16U) {
      const uint8x16_t v = vld1q_u8(src + off);
      uint8x16_t prod = veorq_u8(vqtbl1q_u8(t_lo, vandq_u8(v, mask_0f)),
                                 vqtbl1q_u8(t_hi, vshrq_n_u8(v, 4)));
      if (accumulate_xor) prod = veorq_u8(prod, vld1q_u8(dst + off));
      vst1q_u8(dst + off, prod);
    }
#elif defined(__SSSE3__) || defined(__AVX2__)
    const __m128i t_lo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl_32b));
    const __m128i t_hi = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tbl_32b + 16U));
    const __m128i mask_0f = _mm_set1_epi8(0x0F);
    for (; off + 16U <= len; off += 16U) {
      const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + off));
      __m128i prod = _mm_xor_si128(
          _mm_shuffle_epi8(t_lo, _mm_and_si128(v, mask_0f)),
          _mm_shuffle_epi8(t_hi, _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f)));
      if (accumulate_xor)
        prod = _mm_xor_si128(prod, _mm_loadu_si128(reinterpret_cast<const __m128i*>(dst + off)));
      _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + off), prod);
    }
#endif
  }
  for (; off != len; ++off) {
    const Byte v = src[off];
    const Byte prod = static_cast<Byte>(tbl_32b[v & 0x0FU] ^ tbl_32b[16U + ((v >> 4U) & 0x0FU)]);
    dst[off] = accumulate_xor ? static_cast<Byte>(dst[off] ^ prod) : prod;
  }
}

}  // namespace

std::string_view to_string(ProductCodecBackendMode mode) noexcept {
  switch (mode) {
    case ProductCodecBackendMode::simd_or_isal: return "simd_or_isal";
    case ProductCodecBackendMode::simd_intrinsics_only: return "simd_intrinsics_only";
    case ProductCodecBackendMode::portable_nibble_lut: return "portable_nibble_lut";
    case ProductCodecBackendMode::portable_scalar: return "portable_scalar";
  }
  return "simd_or_isal";
}

bool native_isal_available() noexcept { return isal_bridge().available(); }

std::string_view active_simd_backend_name() noexcept {
  if (isal_bridge().available()) return "intel-isal";
#if defined(__ARM_NEON)
  return "arm64-neon-vqtbl1q";
#elif defined(__AVX2__)
  return "x86_64-avx2-pshufb";
#elif defined(__SSSE3__)
  return "x86_64-ssse3-pshufb";
#else
  return "portable-nibble-lut";
#endif
}

Result<const CachedAxisTablesV22*> lookup_cached_axis_tables_v22(
    std::uint8_t field_id, std::uint16_t k_i, std::uint8_t p_i) {
  if (field_id != 1U)
    return Result<const CachedAxisTablesV22*>::failure(
        PortErrc::invalid_argument, "field_id must be 1 (GF(2^8) 0x11D)");
  if (p_i != 1U && p_i != 2U)
    return Result<const CachedAxisTablesV22*>::failure(
        PortErrc::invalid_argument, "p_i must be 1 (RAID-5) or 2 (RAID-6)");
  if ((p_i == 1U && (k_i < 1U || k_i > kMaxRaid5DataSymbols)) ||
      (p_i == 2U && (k_i < 2U || k_i > kMaxRaid6DataSymbols))) {
    return Result<const CachedAxisTablesV22*>::failure(
        PortErrc::invalid_argument,
        "k_i out of GF(2^8) MDS bound (1..255 for RAID-5, 2..254 for RAID-6)");
  }

  const std::size_t slot_idx =
      static_cast<std::size_t>(p_i - 1U) * 256U + static_cast<std::size_t>(k_i);
  auto& slot = global_axis_cache()[slot_idx];
  std::call_once(slot.once,
                 [&slot, k_i, p_i]() { init_cached_axis_entry(slot.entry, k_i, p_i); });
  return Result<const CachedAxisTablesV22*>::success(&slot.entry);
}

Result<const CachedAxisTablesV22*> validate_and_cache_arbitrary_k_v22(
    std::uint16_t k_i, std::uint8_t p_i) {
  return lookup_cached_axis_tables_v22(1U, k_i, p_i);
}

Result<ProductAxisMatrixV22> build_dedicated_axis_matrix_v22(
    std::uint8_t axis_index, std::uint8_t axis_bits, std::uint8_t axis_parity) {
  if (axis_index >= format::w6::kMaxProductDimensions)
    return Result<ProductAxisMatrixV22>::failure(
        PortErrc::invalid_argument, "axis_index >= 6");
  if (axis_bits < 1U || axis_bits > 8U)
    return Result<ProductAxisMatrixV22>::failure(
        PortErrc::invalid_argument, "axis_bits must satisfy 1 <= b_i <= 8");
  if (axis_parity != 1U && axis_parity != 2U)
    return Result<ProductAxisMatrixV22>::failure(
        PortErrc::invalid_argument, "axis_parity must be 1 or 2");

  // Checked uint16_t width (s_i = 256 when axis_bits == 8; never wraps to 0!).
  const auto s_i = static_cast<std::uint16_t>(1U << axis_bits);
  if (s_i <= axis_parity)
    return Result<ProductAxisMatrixV22>::failure(
        PortErrc::invalid_argument, "E_EMPTY_AXIS: s_i <= p_i yields k_i == 0");
  const auto k_i = static_cast<std::uint16_t>(s_i - axis_parity);

  const auto cached = lookup_cached_axis_tables_v22(1U, k_i, axis_parity);
  if (!cached)
    return Result<ProductAxisMatrixV22>::failure(cached.error());

  ProductAxisMatrixV22 mat{};
  mat.axis_index = axis_index;
  mat.field_id = 1U;
  mat.matrix_id = 1U;
  mat.s_i = s_i;
  mat.k_i = k_i;
  mat.p_i = axis_parity;
  mat.replication_axis = (s_i == 2U && axis_parity == 1U);
  mat.parity_rows = cached.value()->parity_rows.to_bytes();
  mat.isal_gftbls = cached.value()->isal_gftbls.to_bytes();

  const auto val_st = platform::ports::w6::validate_product_axis_matrix_v22(mat);
  if (!val_st.ok())
    return Result<ProductAxisMatrixV22>::failure(val_st.error());
  return Result<ProductAxisMatrixV22>::success(std::move(mat));
}

Status encode_axis_fiber_v22(const CachedAxisTablesV22& tables,
                             std::span<const Byte* const> data_shards,
                             std::span<Byte* const> parity_shards,
                             std::size_t shard_bytes,
                             ProductCodecBackendMode backend_mode) {
  if (tables.field_id != 1U || data_shards.size() != tables.k_i ||
      parity_shards.size() != tables.p_i) {
    return Status::failure(PortErrc::invalid_argument,
                           "encode_axis_fiber_v22 shard count mismatch");
  }
  if (shard_bytes > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return Status::failure(PortErrc::invalid_argument,
                           "shard_bytes exceeds ISA-L int bound");
  }
  if (shard_bytes == 0U) return Status::success();
  for (const Byte* p : data_shards)
    if (p == nullptr)
      return Status::failure(PortErrc::invalid_argument, "null data shard ptr");
  for (Byte* p : parity_shards)
    if (p == nullptr)
      return Status::failure(PortErrc::invalid_argument, "null parity shard ptr");

  if (tables.p_i == 1U) {
    if (backend_mode == ProductCodecBackendMode::portable_scalar ||
        backend_mode == ProductCodecBackendMode::portable_nibble_lut) {
      xor_shards_portable(data_shards, parity_shards[0], shard_bytes);
    } else {
      xor_shards_simd(data_shards, parity_shards[0], shard_bytes);
    }
    return Status::success();
  }

  // RAID-6 (p_i == 2, 2 <= k_i <= 254)
  if (backend_mode == ProductCodecBackendMode::portable_scalar) {
    encode_raid6_pq_scalar(tables, data_shards, parity_shards[0],
                           parity_shards[1], shard_bytes);
    return Status::success();
  }
  if (backend_mode == ProductCodecBackendMode::portable_nibble_lut) {
    encode_raid6_pq_nibble_lut(tables, data_shards, parity_shards[0],
                               parity_shards[1], shard_bytes);
    return Status::success();
  }
  if (backend_mode == ProductCodecBackendMode::simd_or_isal &&
      isal_bridge().available() && shard_bytes >= 32U) {
    std::array<unsigned char*, kMaxAxisWidthV22> src_ptrs{};
    for (std::size_t c = 0U; c != tables.k_i; ++c) {
      src_ptrs[c] = const_cast<unsigned char*>(data_shards[c]);
    }
    std::array<unsigned char*, 2U> dst_ptrs{parity_shards[0], parity_shards[1]};
    isal_bridge().encode_data(
        static_cast<int>(shard_bytes), static_cast<int>(tables.k_i), 2,
        const_cast<unsigned char*>(tables.isal_gftbls.data()), src_ptrs.data(),
        dst_ptrs.data());
    return Status::success();
  }

  encode_raid6_pq_simd(tables, data_shards, parity_shards[0], parity_shards[1],
                       shard_bytes);
  return Status::success();
}

Status reconstruct_axis_fiber_v22(const CachedAxisTablesV22& tables,
                                  std::span<Byte* const> all_line_shards,
                                  std::span<const std::uint8_t> shard_present,
                                  std::size_t shard_bytes,
                                  BoundedAxisDecodeScratchV22& scratch,
                                  ProductCodecBackendMode backend_mode) {
  const auto s_i = static_cast<std::uint16_t>(tables.k_i + tables.p_i);
  if (all_line_shards.size() != s_i || shard_present.size() != s_i) {
    return Status::failure(PortErrc::invalid_argument,
                           "reconstruct_axis_fiber_v22 line arity mismatch");
  }
  std::size_t missing_total = 0U;
  std::size_t missing_data = 0U;
  for (std::uint16_t idx = 0U; idx != s_i; ++idx) {
    if (all_line_shards[idx] == nullptr && shard_bytes > 0U)
      return Status::failure(PortErrc::invalid_argument, "null line buffer");
    if (shard_present[idx] == 0U) {
      if (missing_total < 2U) scratch.erased_positions[missing_total] = idx;
      ++missing_total;
      if (idx < tables.k_i) ++missing_data;
    }
  }
  if (missing_total == 0U || shard_bytes == 0U) return Status::success();
  if (missing_total > tables.p_i) {
    return Status::failure(PortErrc::insufficient_shards,
                           "axis fiber missing shards exceed parity p_i");
  }
  if (!scratch.ensure_shard_scratch(shard_bytes, tables.p_i == 2U)) {
    return Status::failure(PortErrc::no_space,
                           "bounded axis decode scratch limit exceeded");
  }

  const auto xor_fn = (backend_mode == ProductCodecBackendMode::portable_scalar ||
                       backend_mode == ProductCodecBackendMode::portable_nibble_lut)
                          ? &xor_shards_portable
                          : &xor_shards_simd;

  // Case A: All systematic data shards are intact; re-encode missing parity(s).
  if (missing_data == 0U) {
    for (std::uint16_t c = 0U; c != tables.k_i; ++c)
      scratch.helper_ptrs[c] = all_line_shards[c];
    if (tables.p_i == 1U) {
      std::array<Byte*, 1U> par{all_line_shards[tables.k_i]};
      return encode_axis_fiber_v22(
          tables, std::span<const Byte* const>(scratch.helper_ptrs.data(), tables.k_i),
          par, shard_bytes, backend_mode);
    }
    Byte* p_dst = (shard_present[tables.k_i] == 0U) ? all_line_shards[tables.k_i]
                                                    : scratch.temp_p_rem.data();
    Byte* q_dst = (shard_present[tables.k_i + 1U] == 0U)
                      ? all_line_shards[tables.k_i + 1U]
                      : scratch.temp_q_rem.data();
    std::array<Byte*, 2U> par{p_dst, q_dst};
    return encode_axis_fiber_v22(
        tables, std::span<const Byte* const>(scratch.helper_ptrs.data(), tables.k_i),
        par, shard_bytes, backend_mode);
  }

  // Case B: Exactly 1 data shard `a` missing.
  if (missing_data == 1U) {
    const std::uint16_t a = scratch.erased_positions[0];
    if (shard_present[tables.k_i] != 0U) {
      // P survives: D_a = P ^ XOR_{j != a} D_j.
      std::size_t hcount = 0U;
      scratch.helper_ptrs[hcount++] = all_line_shards[tables.k_i];
      for (std::uint16_t j = 0U; j != tables.k_i; ++j) {
        if (j != a) scratch.helper_ptrs[hcount++] = all_line_shards[j];
      }
      xor_fn(std::span<const Byte* const>(scratch.helper_ptrs.data(), hcount),
             all_line_shards[a], shard_bytes);
      if (tables.p_i == 2U && shard_present[tables.k_i + 1U] == 0U) {
        for (std::uint16_t c = 0U; c != tables.k_i; ++c)
          scratch.helper_ptrs[c] = all_line_shards[c];
        std::array<Byte*, 2U> par{scratch.temp_p_rem.data(),
                                  all_line_shards[tables.k_i + 1U]};
        return encode_axis_fiber_v22(
            tables,
            std::span<const Byte* const>(scratch.helper_ptrs.data(), tables.k_i),
            par, shard_bytes, backend_mode);
      }
      return Status::success();
    }

    // P is ALSO missing (so p_i == 2 and Q survives):
    // Q_rem = Q ^ XOR_{j != a} (alpha^j * D_j); D_a = alpha^{-a} * Q_rem.
    std::memcpy(scratch.temp_q_rem.data(), all_line_shards[tables.k_i + 1U],
                shard_bytes);
    const Byte* q_coeffs = tables.parity_rows.data() + tables.k_i;
    const Byte* q_tbls = tables.isal_gftbls.data() + static_cast<std::size_t>(tables.k_i) * 32U;
    for (std::uint16_t j = 0U; j != tables.k_i; ++j) {
      if (j == a) continue;
      gf256_vect_mul_apply(q_tbls + static_cast<std::size_t>(j) * 32U,
                           q_coeffs[j], all_line_shards[j],
                           scratch.temp_q_rem.data(), shard_bytes, true,
                           backend_mode);
    }
    const Byte inv_alpha_a = gf256_inv(gf256_exp(a)).value();
    gf256_init_isal_nibble_table(
        inv_alpha_a, std::span<Byte, 32>(scratch.inv_nibble_tables.data(), 32U));
    gf256_vect_mul_apply(scratch.inv_nibble_tables.data(), inv_alpha_a,
                         scratch.temp_q_rem.data(), all_line_shards[a],
                         shard_bytes, false, backend_mode);
    // Reconstruct P = XOR_{j=0}^{k_i-1} D_j.
    for (std::uint16_t j = 0U; j != tables.k_i; ++j)
      scratch.helper_ptrs[j] = all_line_shards[j];
    xor_fn(std::span<const Byte* const>(scratch.helper_ptrs.data(), tables.k_i),
           all_line_shards[tables.k_i], shard_bytes);
    return Status::success();
  }

  // Case C: 2 data shards `a < b < k_i` missing (p_i == 2, both P & Q survive).
  const std::uint16_t a = scratch.erased_positions[0];
  const std::uint16_t b = scratch.erased_positions[1];
  std::size_t hcount = 0U;
  scratch.helper_ptrs[hcount++] = all_line_shards[tables.k_i];
  for (std::uint16_t j = 0U; j != tables.k_i; ++j) {
    if (j != a && j != b) scratch.helper_ptrs[hcount++] = all_line_shards[j];
  }
  xor_fn(std::span<const Byte* const>(scratch.helper_ptrs.data(), hcount),
         scratch.temp_p_rem.data(), shard_bytes);

  std::memcpy(scratch.temp_q_rem.data(), all_line_shards[tables.k_i + 1U],
              shard_bytes);
  const Byte* q_coeffs = tables.parity_rows.data() + tables.k_i;
  const Byte* q_tbls = tables.isal_gftbls.data() + static_cast<std::size_t>(tables.k_i) * 32U;
  for (std::uint16_t j = 0U; j != tables.k_i; ++j) {
    if (j == a || j == b) continue;
    gf256_vect_mul_apply(q_tbls + static_cast<std::size_t>(j) * 32U, q_coeffs[j],
                         all_line_shards[j], scratch.temp_q_rem.data(),
                         shard_bytes, true, backend_mode);
  }

  const Byte alpha_a = gf256_exp(a);
  const Byte alpha_b = gf256_exp(b);
  const Byte inv_denom = gf256_inv(gf256_add(alpha_a, alpha_b)).value();
  const Byte coeff_p = gf256_mul(alpha_a, inv_denom);
  const Byte coeff_q = inv_denom;
  gf256_init_isal_nibble_table(
      coeff_p, std::span<Byte, 32>(scratch.inv_nibble_tables.data(), 32U));
  gf256_init_isal_nibble_table(
      coeff_q, std::span<Byte, 32>(scratch.inv_nibble_tables.data() + 32U, 32U));

  gf256_vect_mul_apply(scratch.inv_nibble_tables.data(), coeff_p,
                       scratch.temp_p_rem.data(), all_line_shards[b],
                       shard_bytes, false, backend_mode);
  gf256_vect_mul_apply(scratch.inv_nibble_tables.data() + 32U, coeff_q,
                       scratch.temp_q_rem.data(), all_line_shards[b],
                       shard_bytes, true, backend_mode);

  std::array<const Byte*, 2U> pair_ptrs{scratch.temp_p_rem.data(),
                                        all_line_shards[b]};
  xor_fn(pair_ptrs, all_line_shards[a], shard_bytes);
  return Status::success();
}

}  // namespace harnessfs::raid::codec
