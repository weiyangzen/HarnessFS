#include "harnessfs/platform/crypto/blake3.hpp"
#include "harnessfs/platform/crypto/types.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>

#if defined(HFS_HAS_LIBBLAKE3) && __has_include(<blake3.h>)
#include <blake3.h>
#define HFS_USE_LIBBLAKE3 1
#else
#define HFS_USE_LIBBLAKE3 0
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif
#endif

namespace harnessfs::platform::crypto {

#if HFS_USE_LIBBLAKE3

namespace {

inline blake3_hasher* as_impl(std::byte* storage) noexcept {
  return std::launder(reinterpret_cast<blake3_hasher*>(storage));
}

inline const blake3_hasher* as_impl(const std::byte* storage) noexcept {
  return std::launder(reinterpret_cast<const blake3_hasher*>(storage));
}

}  // namespace

Blake3Hasher::Blake3Hasher() noexcept {
  static_assert(sizeof(blake3_hasher) <= sizeof(storage_));
  static_assert(alignof(blake3_hasher) <= 64);
  blake3_hasher_init(as_impl(storage_));
}

Blake3Hasher::Blake3Hasher(std::span<const Byte, 32> key) noexcept {
  blake3_hasher_init_keyed(as_impl(storage_), key.data());
}

Blake3Hasher::Blake3Hasher(DeriveTag, std::string_view context) noexcept {
  blake3_hasher_init_derive_key_raw(
      as_impl(storage_), context.empty() ? "" : context.data(), context.size());
}

Blake3Hasher::~Blake3Hasher() { cleanse_memory(storage_, sizeof(storage_)); }

Blake3Hasher Blake3Hasher::keyed(std::span<const Byte, 32> key) noexcept {
  return Blake3Hasher(key);
}

Blake3Hasher Blake3Hasher::derive_key(std::string_view context) noexcept {
  return Blake3Hasher(DeriveTag{}, context);
}

void Blake3Hasher::update(std::span<const Byte> data) noexcept {
  if (!data.empty()) {
    blake3_hasher_update(as_impl(storage_), data.data(), data.size());
  }
}

Digest256 Blake3Hasher::finalize() const noexcept {
  Digest256 out{};
  blake3_hasher_finalize(as_impl(storage_), out.data(), out.size());
  return out;
}

void Blake3Hasher::reset() noexcept {
  blake3_hasher_reset(as_impl(storage_));
}

const char* blake3_backend_name() noexcept { return "libblake3"; }

#else  // Native C++20 BLAKE3-256 (ARMv8 NEON 4-chunk + portable fallback)

namespace {

inline constexpr std::size_t kBlockLen = 64;
inline constexpr std::size_t kChunkLen = 1024;
inline constexpr std::size_t kMaxDepth = 54;

inline constexpr std::uint32_t kChunkStart = 1U << 0U;
inline constexpr std::uint32_t kChunkEnd = 1U << 1U;
inline constexpr std::uint32_t kParent = 1U << 2U;
inline constexpr std::uint32_t kRoot = 1U << 3U;
inline constexpr std::uint32_t kKeyedHash = 1U << 4U;
inline constexpr std::uint32_t kDeriveKeyContext = 1U << 5U;
inline constexpr std::uint32_t kDeriveKeyMaterial = 1U << 6U;

using Words8 = std::array<std::uint32_t, 8>;
using Words16 = std::array<std::uint32_t, 16>;

inline constexpr Words8 kIv{
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U,
};

inline constexpr std::array<std::array<std::uint8_t, 16>, 7> kMsgSchedule{{
    {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}},
    {{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}},
    {{3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1}},
    {{10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6}},
    {{12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4}},
    {{9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7}},
    {{11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13}},
}};

inline std::uint32_t load_le32(const Byte* p) noexcept {
  std::uint32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

inline void store_le32(Byte* p, std::uint32_t v) noexcept {
  std::memcpy(p, &v, sizeof(v));
}

inline void g_scalar(Words16& s, std::size_t a, std::size_t b, std::size_t c,
                     std::size_t d, std::uint32_t mx,
                     std::uint32_t my) noexcept {
  s[a] = s[a] + s[b] + mx;
  s[d] = std::rotr(s[d] ^ s[a], 16);
  s[c] = s[c] + s[d];
  s[b] = std::rotr(s[b] ^ s[c], 12);
  s[a] = s[a] + s[b] + my;
  s[d] = std::rotr(s[d] ^ s[a], 8);
  s[c] = s[c] + s[d];
  s[b] = std::rotr(s[b] ^ s[c], 7);
}

Words16 compress_block(const Words8& cv, const Words16& m,
                       std::uint64_t counter, std::uint32_t block_len,
                       std::uint32_t flags) noexcept {
  Words16 s{};
  std::copy_n(cv.begin(), 8, s.begin());
  std::copy_n(kIv.begin(), 4, s.begin() + 8);
  s[12] = static_cast<std::uint32_t>(counter);
  s[13] = static_cast<std::uint32_t>(counter >> 32U);
  s[14] = block_len;
  s[15] = flags;

  for (const auto& sched : kMsgSchedule) {
    g_scalar(s, 0, 4, 8, 12, m[sched[0]], m[sched[1]]);
    g_scalar(s, 1, 5, 9, 13, m[sched[2]], m[sched[3]]);
    g_scalar(s, 2, 6, 10, 14, m[sched[4]], m[sched[5]]);
    g_scalar(s, 3, 7, 11, 15, m[sched[6]], m[sched[7]]);
    g_scalar(s, 0, 5, 10, 15, m[sched[8]], m[sched[9]]);
    g_scalar(s, 1, 6, 11, 12, m[sched[10]], m[sched[11]]);
    g_scalar(s, 2, 7, 8, 13, m[sched[12]], m[sched[13]]);
    g_scalar(s, 3, 4, 9, 14, m[sched[14]], m[sched[15]]);
  }
  for (std::size_t i = 0; i < 8; ++i) {
    s[i] ^= s[i + 8];
    s[i + 8] ^= cv[i];
  }
  return s;
}

Words8 compress_in_place(const Words8& cv, const Byte block[kBlockLen],
                         std::uint64_t counter, std::uint32_t block_len,
                         std::uint32_t flags) noexcept {
  Words16 m{};
  for (std::size_t i = 0; i < 16; ++i) {
    m[i] = load_le32(block + i * 4);
  }
  const Words16 out = compress_block(cv, m, counter, block_len, flags);
  Words8 next{};
  std::copy_n(out.begin(), 8, next.begin());
  return next;
}

Words8 parent_cv(const Words8& left, const Words8& right, const Words8& key,
                 std::uint32_t flags) noexcept {
  Words16 m{};
  std::copy_n(left.begin(), 8, m.begin());
  std::copy_n(right.begin(), 8, m.begin() + 8);
  const Words16 out = compress_block(key, m, 0ULL, kBlockLen, flags | kParent);
  Words8 cv{};
  std::copy_n(out.begin(), 8, cv.begin());
  return cv;
}

Digest256 root_digest(const Words8& cv, const Words16& m, std::uint64_t counter,
                      std::uint32_t block_len, std::uint32_t flags) noexcept {
  const Words16 out = compress_block(cv, m, counter, block_len, flags | kRoot);
  Digest256 digest{};
  for (std::size_t i = 0; i < 8; ++i) {
    store_le32(digest.data() + i * 4, out[i]);
  }
  return digest;
}

#if defined(__ARM_NEON)
inline uint32x4_t rotr16_neon(uint32x4_t x) noexcept {
  return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x)));
}

inline uint32x4_t rotr12_neon(uint32x4_t x) noexcept {
  return vsliq_n_u32(vshrq_n_u32(x, 12), x, 20);
}

inline uint32x4_t rotr8_neon(uint32x4_t x) noexcept {
  return vsliq_n_u32(vshrq_n_u32(x, 8), x, 24);
}

inline uint32x4_t rotr7_neon(uint32x4_t x) noexcept {
  return vsliq_n_u32(vshrq_n_u32(x, 7), x, 25);
}

inline void g_neon(uint32x4_t v[16], std::size_t a, std::size_t b,
                   std::size_t c, std::size_t d, uint32x4_t mx,
                   uint32x4_t my) noexcept {
  v[a] = vaddq_u32(vaddq_u32(v[a], v[b]), mx);
  v[d] = rotr16_neon(veorq_u32(v[d], v[a]));
  v[c] = vaddq_u32(v[c], v[d]);
  v[b] = rotr12_neon(veorq_u32(v[b], v[c]));
  v[a] = vaddq_u32(vaddq_u32(v[a], v[b]), my);
  v[d] = rotr8_neon(veorq_u32(v[d], v[a]));
  v[c] = vaddq_u32(v[c], v[d]);
  v[b] = rotr7_neon(veorq_u32(v[b], v[c]));
}

inline void transpose4x4(uint32x4_t& r0, uint32x4_t& r1, uint32x4_t& r2,
                         uint32x4_t& r3) noexcept {
  const uint32x4x2_t t01 = vtrnq_u32(r0, r1);
  const uint32x4x2_t t23 = vtrnq_u32(r2, r3);
  r0 = vcombine_u32(vget_low_u32(t01.val[0]), vget_low_u32(t23.val[0]));
  r1 = vcombine_u32(vget_low_u32(t01.val[1]), vget_low_u32(t23.val[1]));
  r2 = vcombine_u32(vget_high_u32(t01.val[0]), vget_high_u32(t23.val[0]));
  r3 = vcombine_u32(vget_high_u32(t01.val[1]), vget_high_u32(t23.val[1]));
}

void compress4_chunks_neon(const Byte* base, std::uint64_t counter0,
                           const Words8& key, std::uint32_t flags,
                           Words8 out_cvs[4]) noexcept {
  const Byte* p0 = base;
  const Byte* p1 = base + kChunkLen;
  const Byte* p2 = base + 2 * kChunkLen;
  const Byte* p3 = base + 3 * kChunkLen;

  uint32x4_t cv[8];
  for (std::size_t i = 0; i < 8; ++i) {
    cv[i] = vdupq_n_u32(key[i]);
  }

  const std::uint32_t c_lo_arr[4] = {
      static_cast<std::uint32_t>(counter0 + 0ULL),
      static_cast<std::uint32_t>(counter0 + 1ULL),
      static_cast<std::uint32_t>(counter0 + 2ULL),
      static_cast<std::uint32_t>(counter0 + 3ULL),
  };
  const std::uint32_t c_hi_arr[4] = {
      static_cast<std::uint32_t>((counter0 + 0ULL) >> 32U),
      static_cast<std::uint32_t>((counter0 + 1ULL) >> 32U),
      static_cast<std::uint32_t>((counter0 + 2ULL) >> 32U),
      static_cast<std::uint32_t>((counter0 + 3ULL) >> 32U),
  };
  const uint32x4_t c_lo = vld1q_u32(c_lo_arr);
  const uint32x4_t c_hi = vld1q_u32(c_hi_arr);
  const uint32x4_t block_len_vec = vdupq_n_u32(kBlockLen);

  for (std::size_t b = 0; b < 16; ++b) {
    const std::size_t off = b * kBlockLen;
    uint32x4_t m[16];
    for (std::size_t q = 0; q < 4; ++q) {
      const std::size_t qoff = off + q * 16;
      uint32x4_t r0 = vreinterpretq_u32_u8(vld1q_u8(p0 + qoff));
      uint32x4_t r1 = vreinterpretq_u32_u8(vld1q_u8(p1 + qoff));
      uint32x4_t r2 = vreinterpretq_u32_u8(vld1q_u8(p2 + qoff));
      uint32x4_t r3 = vreinterpretq_u32_u8(vld1q_u8(p3 + qoff));
      transpose4x4(r0, r1, r2, r3);
      m[q * 4 + 0] = r0;
      m[q * 4 + 1] = r1;
      m[q * 4 + 2] = r2;
      m[q * 4 + 3] = r3;
    }

    const std::uint32_t bflags = flags | (b == 0 ? kChunkStart : 0U) |
                                 (b == 15 ? kChunkEnd : 0U);
    uint32x4_t v[16];
    for (std::size_t i = 0; i < 8; ++i) {
      v[i] = cv[i];
    }
    v[8] = vdupq_n_u32(kIv[0]);
    v[9] = vdupq_n_u32(kIv[1]);
    v[10] = vdupq_n_u32(kIv[2]);
    v[11] = vdupq_n_u32(kIv[3]);
    v[12] = c_lo;
    v[13] = c_hi;
    v[14] = block_len_vec;
    v[15] = vdupq_n_u32(bflags);

    for (const auto& sched : kMsgSchedule) {
      g_neon(v, 0, 4, 8, 12, m[sched[0]], m[sched[1]]);
      g_neon(v, 1, 5, 9, 13, m[sched[2]], m[sched[3]]);
      g_neon(v, 2, 6, 10, 14, m[sched[4]], m[sched[5]]);
      g_neon(v, 3, 7, 11, 15, m[sched[6]], m[sched[7]]);
      g_neon(v, 0, 5, 10, 15, m[sched[8]], m[sched[9]]);
      g_neon(v, 1, 6, 11, 12, m[sched[10]], m[sched[11]]);
      g_neon(v, 2, 7, 8, 13, m[sched[12]], m[sched[13]]);
      g_neon(v, 3, 4, 9, 14, m[sched[14]], m[sched[15]]);
    }

    for (std::size_t i = 0; i < 8; ++i) {
      cv[i] = veorq_u32(v[i], v[i + 8]);
    }
  }

  for (std::size_t i = 0; i < 8; ++i) {
    alignas(16) std::uint32_t lane[4];
    vst1q_u32(lane, cv[i]);
    out_cvs[0][i] = lane[0];
    out_cvs[1][i] = lane[1];
    out_cvs[2][i] = lane[2];
    out_cvs[3][i] = lane[3];
  }
}
#endif

struct ChunkState {
  Words8 cv{};
  std::uint64_t chunk_counter{0};
  Byte buf[kBlockLen]{};
  std::uint8_t buf_len{0};
  std::uint8_t blocks_compressed{0};
  std::uint32_t flags{0};

  void init(const Words8& key, std::uint64_t counter,
            std::uint32_t base_flags) noexcept {
    cv = key;
    chunk_counter = counter;
    std::memset(buf, 0, sizeof(buf));
    buf_len = 0;
    blocks_compressed = 0;
    flags = base_flags;
  }

  [[nodiscard]] std::size_t len() const noexcept {
    return static_cast<std::size_t>(blocks_compressed) * kBlockLen + buf_len;
  }

  [[nodiscard]] std::uint32_t start_flag() const noexcept {
    return blocks_compressed == 0 ? kChunkStart : 0U;
  }

  void update(const Byte* input, std::size_t input_len) noexcept {
    while (input_len > 0) {
      if (buf_len == kBlockLen) {
        cv = compress_in_place(cv, buf, chunk_counter, kBlockLen,
                               flags | start_flag());
        ++blocks_compressed;
        buf_len = 0;
        std::memset(buf, 0, sizeof(buf));
      }
      const std::size_t take =
          std::min(kBlockLen - static_cast<std::size_t>(buf_len), input_len);
      std::memcpy(buf + buf_len, input, take);
      buf_len = static_cast<std::uint8_t>(buf_len + take);
      input += take;
      input_len -= take;
    }
  }

  void output_parts(Words8& out_cv, Words16& out_m, std::uint64_t& out_counter,
                    std::uint32_t& out_block_len,
                    std::uint32_t& out_flags) const noexcept {
    out_cv = cv;
    Byte padded[kBlockLen]{};
    std::memcpy(padded, buf, buf_len);
    for (std::size_t i = 0; i < 16; ++i) {
      out_m[i] = load_le32(padded + i * 4);
    }
    out_counter = chunk_counter;
    out_block_len = buf_len;
    out_flags = flags | start_flag() | kChunkEnd;
  }

  [[nodiscard]] Words8 output_cv() const noexcept {
    Words8 o_cv{};
    Words16 o_m{};
    std::uint64_t o_cnt = 0;
    std::uint32_t o_blen = 0;
    std::uint32_t o_flags = 0;
    output_parts(o_cv, o_m, o_cnt, o_blen, o_flags);
    const Words16 full = compress_block(o_cv, o_m, o_cnt, o_blen, o_flags);
    Words8 res{};
    std::copy_n(full.begin(), 8, res.begin());
    return res;
  }
};

struct NativeHasherState {
  Words8 key{};
  ChunkState chunk{};
  std::uint8_t cv_stack_len{0};
  Words8 cv_stack[kMaxDepth]{};
  std::uint32_t flags{0};

  void push_cv(const Words8& cv) noexcept {
    cv_stack[cv_stack_len++] = cv;
  }

  Words8 pop_cv() noexcept { return cv_stack[--cv_stack_len]; }

  void add_chunk_cv(Words8 new_cv, std::uint64_t total_chunks) noexcept {
    while ((total_chunks & 1ULL) == 0ULL) {
      new_cv = parent_cv(pop_cv(), new_cv, key, flags);
      total_chunks >>= 1ULL;
    }
    push_cv(new_cv);
  }
};

inline NativeHasherState* as_native(std::byte* storage) noexcept {
  return std::launder(reinterpret_cast<NativeHasherState*>(storage));
}

inline const NativeHasherState* as_native(const std::byte* storage) noexcept {
  return std::launder(reinterpret_cast<const NativeHasherState*>(storage));
}

void init_state(NativeHasherState* st, const Words8& key,
                std::uint32_t flags) noexcept {
  st->key = key;
  st->flags = flags;
  st->cv_stack_len = 0;
  st->chunk.init(key, 0ULL, flags);
}

Words8 words_from_bytes(const Byte bytes[32]) noexcept {
  Words8 w{};
  for (std::size_t i = 0; i < 8; ++i) {
    w[i] = load_le32(bytes + i * 4);
  }
  return w;
}

Words8 derive_context_key(std::string_view context) noexcept {
  alignas(64) std::byte tmp[sizeof(NativeHasherState)]{};
  auto* st = new (tmp) NativeHasherState();
  init_state(st, kIv, kDeriveKeyContext);
  if (!context.empty()) {
    const auto* ptr = reinterpret_cast<const Byte*>(context.data());
    std::size_t rem = context.size();
    while (rem > 0) {
      if (st->chunk.len() == kChunkLen) {
        const Words8 chunk_cv = st->chunk.output_cv();
        const std::uint64_t total = st->chunk.chunk_counter + 1ULL;
        st->add_chunk_cv(chunk_cv, total);
        st->chunk.init(st->key, total, st->flags);
      }
      const std::size_t take = std::min(kChunkLen - st->chunk.len(), rem);
      st->chunk.update(ptr, take);
      ptr += take;
      rem -= take;
    }
  }
  Words8 cv{};
  Words16 m{};
  std::uint64_t cnt = 0;
  std::uint32_t blen = 0;
  std::uint32_t fl = 0;
  st->chunk.output_parts(cv, m, cnt, blen, fl);
  for (std::size_t idx = st->cv_stack_len; idx > 0; --idx) {
    if (idx == st->cv_stack_len) {
      const Words16 full = compress_block(cv, m, cnt, blen, fl);
      Words8 cur{};
      std::copy_n(full.begin(), 8, cur.begin());
      cv = st->key;
      std::copy_n(st->cv_stack[idx - 1].begin(), 8, m.begin());
      std::copy_n(cur.begin(), 8, m.begin() + 8);
      cnt = 0;
      blen = kBlockLen;
      fl = st->flags | kParent;
    } else {
      const Words16 full = compress_block(cv, m, cnt, blen, fl);
      Words8 right{};
      std::copy_n(full.begin(), 8, right.begin());
      cv = st->key;
      std::copy_n(st->cv_stack[idx - 1].begin(), 8, m.begin());
      std::copy_n(right.begin(), 8, m.begin() + 8);
    }
  }
  const Digest256 d = root_digest(cv, m, cnt, blen, fl);
  cleanse_memory(tmp, sizeof(tmp));
  return words_from_bytes(d.data());
}

}  // namespace

Blake3Hasher::Blake3Hasher() noexcept {
  static_assert(sizeof(NativeHasherState) <= sizeof(storage_));
  static_assert(alignof(NativeHasherState) <= 64);
  auto* st = new (storage_) NativeHasherState();
  init_state(st, kIv, 0U);
}

Blake3Hasher::Blake3Hasher(std::span<const Byte, 32> key) noexcept {
  auto* st = new (storage_) NativeHasherState();
  init_state(st, words_from_bytes(key.data()), kKeyedHash);
}

Blake3Hasher::Blake3Hasher(DeriveTag, std::string_view context) noexcept {
  auto* st = new (storage_) NativeHasherState();
  init_state(st, derive_context_key(context), kDeriveKeyMaterial);
}

Blake3Hasher::~Blake3Hasher() { cleanse_memory(storage_, sizeof(storage_)); }

Blake3Hasher Blake3Hasher::keyed(std::span<const Byte, 32> key) noexcept {
  return Blake3Hasher(key);
}

Blake3Hasher Blake3Hasher::derive_key(std::string_view context) noexcept {
  return Blake3Hasher(DeriveTag{}, context);
}

void Blake3Hasher::update(std::span<const Byte> data) noexcept {
  if (data.empty()) {
    return;
  }
  auto* st = as_native(storage_);
  const Byte* p = data.data();
  std::size_t rem = data.size();

  if (st->chunk.len() > 0 && st->chunk.len() < kChunkLen) {
    const std::size_t take = std::min(kChunkLen - st->chunk.len(), rem);
    st->chunk.update(p, take);
    p += take;
    rem -= take;
  }

  while (rem > 0) {
    if (st->chunk.len() == kChunkLen) {
      const Words8 chunk_cv = st->chunk.output_cv();
      const std::uint64_t total = st->chunk.chunk_counter + 1ULL;
      st->add_chunk_cv(chunk_cv, total);
      st->chunk.init(st->key, total, st->flags);
    }

#if defined(__ARM_NEON)
    while (st->chunk.len() == 0 && rem > 4 * kChunkLen) {
      Words8 cvs[4]{};
      compress4_chunks_neon(p, st->chunk.chunk_counter, st->key, st->flags, cvs);
      for (std::size_t c = 0; c < 4; ++c) {
        const std::uint64_t total = st->chunk.chunk_counter + 1ULL;
        st->add_chunk_cv(cvs[c], total);
        st->chunk.chunk_counter = total;
      }
      p += 4 * kChunkLen;
      rem -= 4 * kChunkLen;
    }
#endif

    const std::size_t take = std::min(kChunkLen - st->chunk.len(), rem);
    st->chunk.update(p, take);
    p += take;
    rem -= take;
  }
}

Digest256 Blake3Hasher::finalize() const noexcept {
  const auto* st = as_native(storage_);
  Words8 cv{};
  Words16 m{};
  std::uint64_t cnt = 0;
  std::uint32_t blen = 0;
  std::uint32_t fl = 0;
  st->chunk.output_parts(cv, m, cnt, blen, fl);

  for (std::size_t idx = st->cv_stack_len; idx > 0; --idx) {
    const Words16 full = compress_block(cv, m, cnt, blen, fl);
    Words8 right{};
    std::copy_n(full.begin(), 8, right.begin());
    cv = st->key;
    std::copy_n(st->cv_stack[idx - 1].begin(), 8, m.begin());
    std::copy_n(right.begin(), 8, m.begin() + 8);
    cnt = 0;
    blen = kBlockLen;
    fl = st->flags | kParent;
  }

  return root_digest(cv, m, cnt, blen, fl);
}

void Blake3Hasher::reset() noexcept {
  auto* st = as_native(storage_);
  const Words8 k = st->key;
  const std::uint32_t f = st->flags;
  init_state(st, k, f);
}

const char* blake3_backend_name() noexcept {
#if defined(__ARM_NEON)
  return "native-neon-4way";
#else
  return "native-portable";
#endif
}

#endif  // HFS_USE_LIBBLAKE3

Digest256 blake3_256(std::span<const Byte> data) noexcept {
  Blake3Hasher hasher;
  hasher.update(data);
  return hasher.finalize();
}

Digest256 blake3_keyed(std::span<const Byte, 32> key,
                       std::span<const Byte> data) noexcept {
  Blake3Hasher hasher = Blake3Hasher::keyed(key);
  hasher.update(data);
  return hasher.finalize();
}

Digest256 blake3_derive_key(std::string_view context,
                            std::span<const Byte> material) noexcept {
  Blake3Hasher hasher = Blake3Hasher::derive_key(context);
  hasher.update(material);
  return hasher.finalize();
}

}  // namespace harnessfs::platform::crypto
