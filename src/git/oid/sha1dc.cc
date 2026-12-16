#include <harnessfs/git/oid/sha1dc.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>

namespace harnessfs::git::oid {
namespace {

using Words5 = std::array<std::uint32_t, 5>;
using Words80 = std::array<std::uint32_t, 80>;

inline constexpr Words5 kSha1InitialState{
    0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U,
};

struct DvSpec {
  std::uint8_t dv_type;
  std::uint8_t dv_k;
  std::uint8_t dv_b;
};

// All 32 Marc Stevens SHA-1DC Disturbance Vectors (Type I & Type II families)
inline constexpr std::array<DvSpec, 32> kSha1DcSpecs{{
    {1, 43, 0}, {1, 44, 0}, {1, 45, 0}, {1, 46, 0}, {1, 46, 2}, {1, 47, 0},
    {1, 47, 2}, {1, 48, 0}, {1, 49, 0}, {1, 50, 0}, {1, 50, 2}, {1, 51, 0},
    {1, 51, 2}, {1, 52, 0}, {1, 53, 0}, {1, 54, 0}, {2, 47, 0}, {2, 48, 0},
    {2, 49, 0}, {2, 50, 0}, {2, 50, 2}, {2, 51, 0}, {2, 51, 2}, {2, 52, 0},
    {2, 52, 2}, {2, 53, 0}, {2, 53, 2}, {2, 54, 0}, {2, 54, 2}, {2, 55, 0}, {2, 56, 0}, {2, 57, 0},
}};

struct CompiledDv {
  std::uint8_t dv_type{0};
  std::uint8_t dv_k{0};
  std::uint8_t dv_b{0};
  std::uint8_t test_step{0};
  Words80 dm{};
};

[[nodiscard]] constexpr std::uint32_t sha1_f(std::size_t t, std::uint32_t b, std::uint32_t c,
                                             std::uint32_t d) noexcept {
  if (t < 20U) return (b & c) | ((~b) & d);
  if (t < 40U) return b ^ c ^ d;
  if (t < 60U) return (b & c) | (b & d) | (c & d);
  return b ^ c ^ d;
}

[[nodiscard]] constexpr std::uint32_t sha1_k(std::size_t t) noexcept {
  if (t < 20U) return 0x5A827999U;
  if (t < 40U) return 0x6ED9EBA1U;
  if (t < 60U) return 0x8F1BBCDCU;
  return 0xCA62C1D6U;
}

[[nodiscard]] constexpr std::array<CompiledDv, 32> build_compiled_dvs() noexcept {
  std::array<CompiledDv, 32> table{};
  for (std::size_t idx = 0; idx != kSha1DcSpecs.size(); ++idx) {
    const auto spec = kSha1DcSpecs[idx];
    CompiledDv out{};
    out.dv_type = spec.dv_type;
    out.dv_k = spec.dv_k;
    out.dv_b = spec.dv_b;
    out.test_step = static_cast<std::uint8_t>(spec.dv_k + 13U);

    // DW[-6..79] stored at index (t + 6)
    std::array<std::uint32_t, 86> dw{};
    const int k = static_cast<int>(spec.dv_k);
    const int b = static_cast<int>(spec.dv_b);
    if (spec.dv_type == 1U) {
      dw[static_cast<std::size_t>(k + 15 + 6)] = std::rotl(std::uint32_t{1}, b);
    } else {
      dw[static_cast<std::size_t>(k + 1 + 6)] = std::rotl(std::uint32_t{0x80000000U}, b);
      dw[static_cast<std::size_t>(k + 3 + 6)] = std::rotl(std::uint32_t{0x80000000U}, b);
      dw[static_cast<std::size_t>(k + 15 + 6)] = std::rotl(std::uint32_t{1}, b);
    }
    for (int t = k + 16; t < 80; ++t) {
      const auto ti = static_cast<std::size_t>(t + 6);
      dw[ti] = std::rotl(dw[ti - 3U] ^ dw[ti - 8U] ^ dw[ti - 14U] ^ dw[ti - 16U], 1);
    }
    for (int t = k - 1; t >= -6; --t) {
      const auto ti = static_cast<std::size_t>(t + 6);
      dw[ti] = std::rotr(dw[ti + 16U], 1) ^ dw[ti + 13U] ^ dw[ti + 8U] ^
               dw[ti + 2U];
    }
    for (std::size_t t = 0; t != 80U; ++t) {
      const std::size_t ti = t + 6U;
      out.dm[t] = dw[ti] ^ std::rotl(dw[ti - 1U], 5) ^ dw[ti - 2U] ^
                  std::rotl(dw[ti - 3U], 30) ^ std::rotl(dw[ti - 4U], 30) ^
                  std::rotl(dw[ti - 5U], 30);
    }
    table[idx] = out;
  }
  return table;
}

inline constexpr std::array<CompiledDv, 32> kCompiledDvs = build_compiled_dvs();
static_assert(kCompiledDvs[0].dm[0] == 0x08000000U);
static_assert(kCompiledDvs[0].dm[1] == 0x9800000CU);
static_assert(kCompiledDvs[16].dm[0] == 0x20000010U);
static_assert(kCompiledDvs[16].dm[1] == 0x2400001CU);

[[nodiscard]] std::uint32_t load_be32(const Byte* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24U) |
         (static_cast<std::uint32_t>(p[1]) << 16U) |
         (static_cast<std::uint32_t>(p[2]) << 8U) |
         static_cast<std::uint32_t>(p[3]);
}

void store_be32(Byte* p, std::uint32_t v) noexcept {
  p[0] = static_cast<Byte>((v >> 24U) & 0xFFU);
  p[1] = static_cast<Byte>((v >> 16U) & 0xFFU);
  p[2] = static_cast<Byte>((v >> 8U) & 0xFFU);
  p[3] = static_cast<Byte>(v & 0xFFU);
}

[[nodiscard]] Words5 compress_words_only(const Words5& ihv_in, const Words80& w) noexcept {
  auto [a, b, c, d, e] = ihv_in;
  for (std::size_t t = 0; t != 80U; ++t) {
    const std::uint32_t na = std::rotl(a, 5) + sha1_f(t, b, c, d) + e + sha1_k(t) + w[t];
    e = d;
    d = c;
    c = std::rotl(b, 30);
    b = a;
    a = na;
  }
  return {ihv_in[0] + a, ihv_in[1] + b, ihv_in[2] + c, ihv_in[3] + d, ihv_in[4] + e};
}

void serialize_state(const Words5& s, Sha1Digest& out) noexcept {
  for (std::size_t i = 0; i != 5U; ++i) {
    store_be32(out.data() + i * 4U, s[i]);
  }
}

template <std::size_t N>
std::string bytes_to_lower_hex(std::span<const Byte, N> bytes) noexcept {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(N * 2U, '0');
  for (std::size_t i = 0; i != N; ++i) {
    out[i * 2U] = kHex[(bytes[i] >> 4U) & 0x0FU];
    out[i * 2U + 1U] = kHex[bytes[i] & 0x0FU];
  }
  return out;
}

}  // namespace

Sha1DcHasher::Sha1DcHasher() noexcept { reset(); }

void Sha1DcHasher::reset() noexcept {
  ihv_ = kSha1InitialState;
  safe_ihv_ = kSha1InitialState;
  for (auto& p : prev_ihvout2_) p = {};
  has_prev_block_ = false;
  total_bytes_ = 0;
  blocks_processed_ = 0;
  buffer_.fill(0U);
  buffer_len_ = 0;
  detection_ = {};
}

void Sha1DcHasher::process_block(const Byte block[64], Words5& state,
    std::array<Words5, 32>& prev_ihvout2, bool& has_prev_block,
    std::uint64_t block_idx, Sha1DcDetectionInfo& det) const noexcept {
  Words80 w{};
  for (std::size_t i = 0; i != 16U; ++i) {
    w[i] = load_be32(block + i * 4U);
  }
  for (std::size_t t = 16U; t != 80U; ++t) {
    w[t] = std::rotl(w[t - 3U] ^ w[t - 8U] ^ w[t - 14U] ^ w[t - 16U], 1);
  }

  std::array<Words5, 81> q_trace{};
  q_trace[0] = state;
  auto [a, b, c, d, e] = state;
  for (std::size_t t = 0; t != 80U; ++t) {
    const std::uint32_t na = std::rotl(a, 5) + sha1_f(t, b, c, d) + e + sha1_k(t) + w[t];
    e = d;
    d = c;
    c = std::rotl(b, 30);
    b = a;
    a = na;
    q_trace[t + 1U] = {a, b, c, d, e};
  }
  const Words5 ihv_out{state[0] + a, state[1] + b, state[2] + c, state[3] + d, state[4] + e};

  std::array<Words5, 32> next_prev_ihvout2{};
  bool block_collided = false;

  for (std::size_t idx = 0; idx != kCompiledDvs.size(); ++idx) {
    const auto& dv = kCompiledDvs[idx];
    Words80 me2{};
    for (std::size_t t = 0; t != 80U; ++t) {
      me2[t] = w[t] ^ dv.dm[t];
    }

    // Backward recompression from quiet state Q[test_step] down to Q'[0]
    auto [ba, bb, bc, bd, be] = q_trace[dv.test_step];
    for (std::size_t step_rev = dv.test_step; step_rev != 0U; --step_rev) {
      const std::size_t t = step_rev - 1U;
      const std::uint32_t pa = bb;
      const std::uint32_t pb = std::rotl(bc, 2);
      const std::uint32_t pc = bd;
      const std::uint32_t pd = be;
      const std::uint32_t sum = std::rotl(pa, 5) + sha1_f(t, pb, pc, pd) + sha1_k(t) + me2[t];
      const std::uint32_t pe = ba - sum;
      ba = pa;
      bb = pb;
      bc = pc;
      bd = pd;
      be = pe;
    }
    const Words5 ihv_in2{ba, bb, bc, bd, be};

    // Forward recompression from quiet state Q[test_step] up to Q'[80]
    auto [fa, fb, fc, fd, fe] = q_trace[dv.test_step];
    for (std::size_t t = dv.test_step; t != 80U; ++t) {
      const std::uint32_t na = std::rotl(fa, 5) + sha1_f(t, fb, fc, fd) + fe + sha1_k(t) + me2[t];
      fe = fd;
      fd = fc;
      fc = std::rotl(fb, 30);
      fb = fa;
      fa = na;
    }
    const Words5 ihv_out2{ihv_in2[0] + fa, ihv_in2[1] + fb, ihv_in2[2] + fc, ihv_in2[3] + fd, ihv_in2[4] + fe};
    next_prev_ihvout2[idx] = ihv_out2;

    if (ihv_in2 == state || ihv_out2 == ihv_out || (has_prev_block && ihv_in2 == prev_ihvout2[idx])) {
      block_collided = true;
      if (!det.collision_detected) {
        det.collision_detected = true;
        det.colliding_block_index = block_idx;
        det.dv_type = dv.dv_type;
        det.dv_k = dv.dv_k;
        det.dv_b = dv.dv_b;
      }
    }
  }

  prev_ihvout2 = next_prev_ihvout2;
  has_prev_block = true;
  state = ihv_out;

  // Store whether this specific block collided by tagging via caller safe_ihv_
  (void)block_collided;
}

void Sha1DcHasher::update(std::span<const Byte> data) noexcept {
  total_bytes_ += data.size();
  std::size_t off = 0;

  if (buffer_len_ != 0U) {
    const std::size_t take = std::min<std::size_t>(64U - buffer_len_, data.size());
    std::memcpy(buffer_.data() + buffer_len_, data.data(), take);
    buffer_len_ += take;
    off += take;
    if (buffer_len_ == 64U) {
      const bool had_coll = detection_.collision_detected;
      const Words5 pre_state = ihv_;
      process_block(buffer_.data(), ihv_, prev_ihvout2_, has_prev_block_, blocks_processed_, detection_);
      Words80 w{};
      for (std::size_t i = 0; i != 16U; ++i) w[i] = load_be32(buffer_.data() + i * 4U);
      for (std::size_t t = 16U; t != 80U; ++t) {
        w[t] = std::rotl(w[t - 3U] ^ w[t - 8U] ^ w[t - 14U] ^ w[t - 16U], 1);
      }
      safe_ihv_ = compress_words_only(safe_ihv_, w);
      if (!had_coll && detection_.collision_detected) {
        // Stevens safe-hash: re-compress colliding block twice more
        (void)pre_state;
        safe_ihv_ = compress_words_only(safe_ihv_, w);
        safe_ihv_ = compress_words_only(safe_ihv_, w);
      }
      ++blocks_processed_;
      buffer_len_ = 0U;
    }
  }

  while (data.size() - off >= 64U) {
    const Byte* blk = data.data() + off;
    const bool had_coll = detection_.collision_detected;
    process_block(blk, ihv_, prev_ihvout2_, has_prev_block_, blocks_processed_, detection_);
    Words80 w{};
    for (std::size_t i = 0; i != 16U; ++i) w[i] = load_be32(blk + i * 4U);
    for (std::size_t t = 16U; t != 80U; ++t) {
      w[t] = std::rotl(w[t - 3U] ^ w[t - 8U] ^ w[t - 14U] ^ w[t - 16U], 1);
    }
    safe_ihv_ = compress_words_only(safe_ihv_, w);
    if (!had_coll && detection_.collision_detected) {
      safe_ihv_ = compress_words_only(safe_ihv_, w);
      safe_ihv_ = compress_words_only(safe_ihv_, w);
    }
    ++blocks_processed_;
    off += 64U;
  }

  if (off < data.size()) {
    const std::size_t rem = data.size() - off;
    std::memcpy(buffer_.data(), data.data() + off, rem);
    buffer_len_ = rem;
  }
}

Sha1DcOutput Sha1DcHasher::finalize() const noexcept {
  Words5 final_ihv = ihv_;
  Words5 final_safe = safe_ihv_;
  auto prev_out2 = prev_ihvout2_;
  bool has_prev = has_prev_block_;
  std::uint64_t blk_idx = blocks_processed_;
  Sha1DcDetectionInfo det = detection_;

  const auto compress_tail = [&](const Byte blk[64]) noexcept {
    const bool had_coll = det.collision_detected;
    process_block(blk, final_ihv, prev_out2, has_prev, blk_idx, det);
    Words80 w{};
    for (std::size_t i = 0; i != 16U; ++i) w[i] = load_be32(blk + i * 4U);
    for (std::size_t t = 16U; t != 80U; ++t) {
      w[t] = std::rotl(w[t - 3U] ^ w[t - 8U] ^ w[t - 14U] ^ w[t - 16U], 1);
    }
    final_safe = compress_words_only(final_safe, w);
    if (!had_coll && det.collision_detected) {
      final_safe = compress_words_only(final_safe, w);
      final_safe = compress_words_only(final_safe, w);
    }
    ++blk_idx;
  };

  std::array<Byte, 64> pad{};
  std::memcpy(pad.data(), buffer_.data(), buffer_len_);
  pad[buffer_len_] = 0x80U;
  if (buffer_len_ >= 56U) {
    compress_tail(pad.data());
    pad.fill(0U);
  }
  const std::uint64_t bit_len = total_bytes_ * 8ULL;
  store_be32(pad.data() + 56U, static_cast<std::uint32_t>(bit_len >> 32U));
  store_be32(pad.data() + 60U, static_cast<std::uint32_t>(bit_len & 0xFFFFFFFFULL));
  compress_tail(pad.data());

  Sha1DcOutput out;
  serialize_state(final_ihv, out.standard_sha1);
  serialize_state(det.collision_detected ? final_safe : final_ihv, out.safe_sha1);
  out.detection = det;
  return out;
}

bool Sha1DcHasher::inspect_aligned_block_pair(std::span<const Byte> aligned_stream,
    Sha1DcDetectionInfo* out_info) noexcept {
  Sha1DcHasher h;
  h.update(aligned_stream);
  const auto res = h.finalize();
  if (out_info != nullptr) *out_info = res.detection;
  return res.detection.collision_detected;
}

Sha1DcOutput sha1dc_evaluate(std::span<const Byte> data) noexcept {
  Sha1DcHasher h;
  h.update(data);
  return h.finalize();
}

std::string sha1_to_hex(std::span<const Byte, 20> digest) noexcept {
  return bytes_to_lower_hex<20>(digest);
}

std::string sha256_to_hex(std::span<const Byte, 32> digest) noexcept {
  return bytes_to_lower_hex<32>(digest);
}

}  // namespace harnessfs::git::oid
