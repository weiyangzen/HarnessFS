#include "internal.hpp"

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
#include <span>
#include <vector>

namespace harnessfs::codec::detail {
namespace {

using InitTables = void (*)(int, int, unsigned char*, unsigned char*);
using EncodeData = void (*)(int, int, int, unsigned char*, unsigned char**,
                            unsigned char**);

#if !defined(HFS_HAS_LIBISAL)
template <class Function>
Function load_function(void* handle, const char* name) noexcept {
  void* symbol = dlsym(handle, name);
  Function function = nullptr;
  static_assert(sizeof(function) == sizeof(symbol));
  std::memcpy(&function, &symbol, sizeof(function));
  return function;
}
#endif

struct NativeApi {
  void* handle{};
  InitTables init_tables{};
  EncodeData encode_data{};

  NativeApi() noexcept {
#if defined(HFS_HAS_LIBISAL)
    init_tables = &::ec_init_tables;
    encode_data = &::ec_encode_data;
#else
#if defined(__APPLE__)
    for (const char* candidate : {"libisal.2.dylib", "libisal.dylib"}) {
      handle = dlopen(candidate, RTLD_NOW | RTLD_LOCAL);
      if (handle != nullptr) break;
    }
#else
    handle = dlopen("libisal.so.2", RTLD_NOW | RTLD_LOCAL);
#endif
    if (handle == nullptr) return;
    init_tables = load_function<InitTables>(handle, "ec_init_tables");
    encode_data = load_function<EncodeData>(handle, "ec_encode_data");
    if (init_tables == nullptr || encode_data == nullptr) {
      init_tables = nullptr;
      encode_data = nullptr;
      dlclose(handle);
      handle = nullptr;
    }
#endif
  }

  NativeApi(const NativeApi&) = delete;
  NativeApi& operator=(const NativeApi&) = delete;
};

NativeApi& native_api() noexcept {
  static NativeApi api;
  return api;
}

void build_nibble_table(Byte coeff, std::array<Byte, 32>& table) noexcept {
  for (unsigned nibble = 0; nibble != 16; ++nibble) {
    table[nibble] = gf_multiply(coeff, static_cast<Byte>(nibble));
    table[16U + nibble] = gf_multiply(coeff, static_cast<Byte>(nibble << 4U));
  }
}

struct CachedParityTables {
  std::uint8_t k{};
  std::uint8_t m{};
  std::array<Byte, 8> coeffs{};
  std::array<unsigned char, 2 * 4 * 32> isal_tables{};
  std::array<std::array<Byte, 32>, 8> nibble_tables{};
  bool has_native_tables{false};
};

CachedParityTables make_cached_parity(MatrixId id) noexcept {
  CachedParityTables cached;
  const auto desc = geometry(id);
  if (!desc || desc->replicated()) return cached;
  cached.k = desc->data_shards;
  cached.m = desc->parity_shards;
  for (std::size_t col = 0; col != cached.k; ++col) {
    cached.coeffs[col] = 1;
    build_nibble_table(1, cached.nibble_tables[col]);
  }
  if (cached.m == 2) {
    Byte q = 1;
    for (std::size_t col = 0; col != cached.k; ++col) {
      cached.coeffs[cached.k + col] = q;
      build_nibble_table(q, cached.nibble_tables[cached.k + col]);
      q = gf_multiply(q, 2);
    }
  }
  const auto& api = native_api();
  if (api.init_tables != nullptr && api.encode_data != nullptr) {
    api.init_tables(static_cast<int>(cached.k), static_cast<int>(cached.m),
                    cached.coeffs.data(), cached.isal_tables.data());
    cached.has_native_tables = true;
  }
  return cached;
}

const CachedParityTables* lookup_cached_parity(MatrixId id) noexcept {
  switch (id) {
    case MatrixId::xor_2_1_v1: { static const auto t = make_cached_parity(id); return &t; }
    case MatrixId::xor_3_1_v1: { static const auto t = make_cached_parity(id); return &t; }
    case MatrixId::xor_4_1_v1: { static const auto t = make_cached_parity(id); return &t; }
    case MatrixId::pq_2_2_v1: { static const auto t = make_cached_parity(id); return &t; }
    case MatrixId::pq_3_2_v1: { static const auto t = make_cached_parity(id); return &t; }
    case MatrixId::pq_4_2_v1: { static const auto t = make_cached_parity(id); return &t; }
    case MatrixId::rep2_v1:
    case MatrixId::rep3_v1:
      break;
  }
  return nullptr;
}

void xor_tail_scalar(const Byte* const* inputs, std::size_t columns,
                     Byte* out, std::size_t offset,
                     std::size_t shard_size) noexcept {
  for (; offset + 8 <= shard_size; offset += 8) {
    std::uint64_t acc = 0;
    for (std::size_t col = 0; col != columns; ++col) {
      std::uint64_t word{};
      std::memcpy(&word, inputs[col] + offset, sizeof(word));
      acc ^= word;
    }
    std::memcpy(out + offset, &acc, sizeof(acc));
  }
  for (; offset != shard_size; ++offset) {
    Byte acc = 0;
    for (std::size_t col = 0; col != columns; ++col) acc ^= inputs[col][offset];
    out[offset] = acc;
  }
}

#if defined(__ARM_NEON)
template <std::size_t Cols>
std::size_t xor_neon_64(const Byte* const* inputs, Byte* out,
                        std::size_t shard_size) noexcept {
  std::size_t offset = 0;
  for (; offset + 64 <= shard_size; offset += 64) {
    for (std::size_t lane = 0; lane != 4; ++lane) {
      const std::size_t off = offset + lane * 16;
      uint8x16_t acc = vld1q_u8(inputs[0] + off);
      for (std::size_t c = 1; c != Cols; ++c) {
        acc = veorq_u8(acc, vld1q_u8(inputs[c] + off));
      }
      vst1q_u8(out + off, acc);
    }
  }
  return offset;
}
#endif

void xor_multi_way(std::span<const Byte* const> inputs, Byte* out,
                   std::size_t shard_size) noexcept {
  const std::size_t columns = inputs.size();
  std::size_t offset = 0;
#if defined(__ARM_NEON)
  if (columns == 2) offset = xor_neon_64<2>(inputs.data(), out, shard_size);
  else if (columns == 3) offset = xor_neon_64<3>(inputs.data(), out, shard_size);
  else if (columns == 4) offset = xor_neon_64<4>(inputs.data(), out, shard_size);
  for (; offset + 16 <= shard_size; offset += 16) {
    uint8x16_t acc = vld1q_u8(inputs[0] + offset);
    for (std::size_t col = 1; col != columns; ++col) {
      acc = veorq_u8(acc, vld1q_u8(inputs[col] + offset));
    }
    vst1q_u8(out + offset, acc);
  }
#elif defined(__AVX2__)
  for (; offset + 64 <= shard_size; offset += 64) {
    __m256i a0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inputs[0] + offset));
    __m256i a1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inputs[0] + offset + 32));
    for (std::size_t col = 1; col != columns; ++col) {
      a0 = _mm256_xor_si256(a0, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inputs[col] + offset)));
      a1 = _mm256_xor_si256(a1, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(inputs[col] + offset + 32)));
    }
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + offset), a0);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + offset + 32), a1);
  }
#endif
  xor_tail_scalar(inputs.data(), columns, out, offset, shard_size);
}

#if defined(__ARM_NEON)
inline uint8x16_t gf_mul2_neon(uint8x16_t v, uint8x16_t poly) noexcept {
  const uint8x16_t hi = vreinterpretq_u8_s8(vshrq_n_s8(vreinterpretq_s8_u8(v), 7));
  return veorq_u8(vshlq_n_u8(v, 1), vandq_u8(hi, poly));
}

inline uint8x16_t gf_mul_tbl_neon(uint8x16_t v, uint8x16_t lo_t,
                                  uint8x16_t hi_t, uint8x16_t mask) noexcept {
  return veorq_u8(vqtbl1q_u8(lo_t, vandq_u8(v, mask)),
                  vqtbl1q_u8(hi_t, vshrq_n_u8(v, 4)));
}

void pq_fused_neon(std::span<const Byte* const> inputs,
                   std::span<Byte* const> outputs, std::size_t shard_size,
                   const CachedParityTables& cached) noexcept {
  const std::size_t k = inputs.size();
  Byte* p_out = outputs[0];
  Byte* q_out = outputs[1];
  const uint8x16_t poly = vdupq_n_u8(0x1dU);
  const uint8x16_t mask = vdupq_n_u8(0x0fU);
  const uint8x16_t t2_lo = k >= 3 ? vld1q_u8(cached.nibble_tables[k + 2].data()) : vdupq_n_u8(0);
  const uint8x16_t t2_hi = k >= 3 ? vld1q_u8(cached.nibble_tables[k + 2].data() + 16) : vdupq_n_u8(0);
  const uint8x16_t t3_lo = k == 4 ? vld1q_u8(cached.nibble_tables[k + 3].data()) : vdupq_n_u8(0);
  const uint8x16_t t3_hi = k == 4 ? vld1q_u8(cached.nibble_tables[k + 3].data() + 16) : vdupq_n_u8(0);

  std::size_t offset = 0;
  for (; offset + 64 <= shard_size; offset += 64) {
    for (std::size_t lane = 0; lane != 4; ++lane) {
      const std::size_t off = offset + lane * 16;
      const uint8x16_t v0 = vld1q_u8(inputs[0] + off);
      const uint8x16_t v1 = vld1q_u8(inputs[1] + off);
      uint8x16_t p = veorq_u8(v0, v1);
      uint8x16_t q = veorq_u8(v0, gf_mul2_neon(v1, poly));
      if (k >= 3) {
        const uint8x16_t v2 = vld1q_u8(inputs[2] + off);
        p = veorq_u8(p, v2);
        q = veorq_u8(q, gf_mul_tbl_neon(v2, t2_lo, t2_hi, mask));
      }
      if (k == 4) {
        const uint8x16_t v3 = vld1q_u8(inputs[3] + off);
        p = veorq_u8(p, v3);
        q = veorq_u8(q, gf_mul_tbl_neon(v3, t3_lo, t3_hi, mask));
      }
      vst1q_u8(p_out + off, p);
      vst1q_u8(q_out + off, q);
    }
  }
  for (; offset != shard_size; ++offset) {
    Byte p = inputs[0][offset];
    Byte q = p;
    for (std::size_t col = 1; col != k; ++col) {
      const Byte v = inputs[col][offset];
      p ^= v;
      const auto& tbl = cached.nibble_tables[k + col];
      q ^= tbl[v & 0x0fU] ^ tbl[16U + (v >> 4U)];
    }
    p_out[offset] = p;
    q_out[offset] = q;
  }
}
#endif

void apply_row_table(std::span<const Byte* const> inputs, Byte* out,
                     std::span<const Byte> row_coeffs,
                     std::span<const std::array<Byte, 32>> row_tables,
                     std::size_t shard_size) noexcept {
  const std::size_t columns = inputs.size();
  if (columns >= 2 &&
      std::all_of(row_coeffs.begin(), row_coeffs.begin() + static_cast<std::ptrdiff_t>(columns),
                  [](Byte c) { return c == 1; })) {
    xor_multi_way(inputs, out, shard_size);
    return;
  }

  bool initialized = false;
  for (std::size_t col = 0; col != columns; ++col) {
    const Byte coeff = row_coeffs[col];
    if (coeff == 0) continue;
    const Byte* in = inputs[col];
    if (coeff == 1) {
      if (!initialized) {
        std::memcpy(out, in, shard_size);
        initialized = true;
      } else {
        std::size_t offset = 0;
#if defined(__ARM_NEON)
        for (; offset + 16 <= shard_size; offset += 16) {
          vst1q_u8(out + offset, veorq_u8(vld1q_u8(out + offset), vld1q_u8(in + offset)));
        }
#elif defined(__AVX2__)
        for (; offset + 32 <= shard_size; offset += 32) {
          _mm256_storeu_si256(
              reinterpret_cast<__m256i*>(out + offset),
              _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(out + offset)),
                               _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + offset))));
        }
#endif
        for (; offset + 8 <= shard_size; offset += 8) {
          std::uint64_t a{}, b{};
          std::memcpy(&a, out + offset, 8);
          std::memcpy(&b, in + offset, 8);
          a ^= b;
          std::memcpy(out + offset, &a, 8);
        }
        for (; offset != shard_size; ++offset) out[offset] ^= in[offset];
      }
      continue;
    }

    const auto& table = row_tables[col];
    std::size_t offset = 0;
#if defined(__ARM_NEON)
    const uint8x16_t lo_t = vld1q_u8(table.data());
    const uint8x16_t hi_t = vld1q_u8(table.data() + 16);
    const uint8x16_t mask = vdupq_n_u8(0x0fU);
    for (; offset + 16 <= shard_size; offset += 16) {
      const uint8x16_t prod = gf_mul_tbl_neon(vld1q_u8(in + offset), lo_t, hi_t, mask);
      vst1q_u8(out + offset, initialized ? veorq_u8(vld1q_u8(out + offset), prod) : prod);
    }
#elif defined(__AVX2__)
    const __m256i lo_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(reinterpret_cast<const __m128i*>(table.data())));
    const __m256i hi_t = _mm256_broadcastsi128_si256(_mm_loadu_si128(reinterpret_cast<const __m128i*>(table.data() + 16)));
    const __m256i mask = _mm256_set1_epi8(0x0f);
    for (; offset + 32 <= shard_size; offset += 32) {
      const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + offset));
      const __m256i prod = _mm256_xor_si256(
          _mm256_shuffle_epi8(lo_t, _mm256_and_si256(v, mask)),
          _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi16(v, 4), mask)));
      _mm256_storeu_si256(
          reinterpret_cast<__m256i*>(out + offset),
          initialized ? _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(out + offset)), prod) : prod);
    }
#elif defined(__SSSE3__)
    const __m128i lo_t = _mm_loadu_si128(reinterpret_cast<const __m128i*>(table.data()));
    const __m128i hi_t = _mm_loadu_si128(reinterpret_cast<const __m128i*>(table.data() + 16));
    const __m128i mask = _mm_set1_epi8(0x0f);
    for (; offset + 16 <= shard_size; offset += 16) {
      const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + offset));
      const __m128i prod = _mm_xor_si128(
          _mm_shuffle_epi8(lo_t, _mm_and_si128(v, mask)),
          _mm_shuffle_epi8(hi_t, _mm_and_si128(_mm_srli_epi16(v, 4), mask)));
      _mm_storeu_si128(
          reinterpret_cast<__m128i*>(out + offset),
          initialized ? _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(out + offset)), prod) : prod);
    }
#endif
    for (; offset != shard_size; ++offset) {
      const Byte value = in[offset];
      const Byte prod = table[value & 0x0fU] ^ table[16U + (value >> 4U)];
      out[offset] = initialized ? static_cast<Byte>(out[offset] ^ prod) : prod;
    }
    initialized = true;
  }
  if (!initialized) std::fill_n(out, shard_size, Byte{0});
}

void apply_native_into(std::span<const Byte* const> inputs,
                       std::span<Byte* const> outputs,
                       std::span<const Byte> coefficients,
                       std::size_t shard_size,
                       const CachedParityTables* cached) noexcept {
  const auto& api = native_api();
  std::array<unsigned char*, kMaximumShards> in_ptrs{};
  std::array<unsigned char*, kMaximumShards> out_ptrs{};
  for (std::size_t i = 0; i != inputs.size(); ++i) {
    in_ptrs[i] = const_cast<unsigned char*>(inputs[i]);
  }
  for (std::size_t r = 0; r != outputs.size(); ++r) out_ptrs[r] = outputs[r];
  if (cached != nullptr && cached->has_native_tables &&
      outputs.size() == cached->m && inputs.size() == cached->k) {
    api.encode_data(static_cast<int>(shard_size), static_cast<int>(cached->k),
                    static_cast<int>(cached->m),
                    const_cast<unsigned char*>(cached->isal_tables.data()),
                    in_ptrs.data(), out_ptrs.data());
    return;
  }
  std::array<unsigned char, kMaximumShards * kMaximumShards> native_coeffs{};
  std::array<unsigned char, kMaximumShards * kMaximumShards * 32U> tables{};
  std::copy_n(coefficients.begin(), coefficients.size(), native_coeffs.begin());
  api.init_tables(static_cast<int>(inputs.size()),
                  static_cast<int>(outputs.size()), native_coeffs.data(),
                  tables.data());
  api.encode_data(static_cast<int>(shard_size), static_cast<int>(inputs.size()),
                  static_cast<int>(outputs.size()), tables.data(),
                  in_ptrs.data(), out_ptrs.data());
}

void apply_tables_into(std::span<const Byte* const> inputs,
                       std::span<Byte* const> outputs,
                       std::span<const Byte> coefficients,
                       std::size_t shard_size,
                       const CachedParityTables* cached) noexcept {
  const std::size_t columns = inputs.size();
  const std::size_t output_rows = outputs.size();
  if (cached != nullptr && outputs.size() == cached->m &&
      inputs.size() == cached->k) {
    if (cached->m == 1) {
      xor_multi_way(inputs, outputs[0], shard_size);
      return;
    }
#if defined(__ARM_NEON)
    if (cached->m == 2 && columns >= 2 && columns <= 4) {
      pq_fused_neon(inputs, outputs, shard_size, *cached);
      return;
    }
#endif
    for (std::size_t row = 0; row != output_rows; ++row) {
      apply_row_table(
          inputs, outputs[row],
          std::span<const Byte>(cached->coeffs).subspan(row * columns, columns),
          std::span<const std::array<Byte, 32>>(cached->nibble_tables).subspan(row * columns, columns),
          shard_size);
    }
    return;
  }
  std::array<std::array<Byte, 32>, kMaximumShards * kMaximumShards> tables{};
  for (std::size_t row = 0; row != output_rows; ++row) {
    for (std::size_t col = 0; col != columns; ++col) {
      const Byte coeff = coefficients[row * columns + col];
      if (coeff > 1) build_nibble_table(coeff, tables[row * columns + col]);
    }
    apply_row_table(
        inputs, outputs[row], coefficients.subspan(row * columns, columns),
        std::span<const std::array<Byte, 32>>(tables).subspan(row * columns, columns),
        shard_size);
  }
}

}  // namespace

bool native_isa_l_available() noexcept {
  const auto& api = native_api();
  return api.init_tables != nullptr && api.encode_data != nullptr;
}

void apply_production_into(std::span<const Byte* const> inputs,
                           std::span<Byte* const> outputs,
                           std::span<const Byte> coefficients,
                           std::size_t shard_size,
                           std::optional<MatrixId> parity_matrix_id) noexcept {
  if (inputs.empty() || outputs.empty() || shard_size == 0 ||
      inputs.size() > kMaximumShards || outputs.size() > kMaximumShards) {
    return;
  }
  const CachedParityTables* cached =
      parity_matrix_id ? lookup_cached_parity(*parity_matrix_id) : nullptr;
  if (native_isa_l_available() &&
      shard_size <= static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    apply_native_into(inputs, outputs, coefficients, shard_size, cached);
    return;
  }
  apply_tables_into(inputs, outputs, coefficients, shard_size, cached);
}

std::vector<Shard> apply_production(std::span<const Shard> inputs,
                                    std::span<const Byte> coefficients,
                                    std::size_t output_rows,
                                    std::size_t shard_size) {
  std::vector<Shard> outputs(output_rows, Shard(shard_size, 0));
  std::array<const Byte*, kMaximumShards> in_ptrs{};
  std::array<Byte*, kMaximumShards> out_ptrs{};
  for (std::size_t i = 0; i != inputs.size(); ++i) in_ptrs[i] = inputs[i].data();
  for (std::size_t r = 0; r != output_rows; ++r) out_ptrs[r] = outputs[r].data();
  apply_production_into({in_ptrs.data(), inputs.size()},
                        {out_ptrs.data(), output_rows}, coefficients,
                        shard_size);
  return outputs;
}

}  // namespace harnessfs::codec::detail

namespace harnessfs::codec {

ProductionEngine production_engine() noexcept {
  return detail::native_isa_l_available()
             ? ProductionEngine::native_isa_l
             : ProductionEngine::isa_l_compatible_tables;
}

}  // namespace harnessfs::codec
