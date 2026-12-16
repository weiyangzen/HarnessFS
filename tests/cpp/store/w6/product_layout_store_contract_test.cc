#include <harnessfs/store/w6/product_layout_store.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <numeric>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

namespace fw6 = harnessfs::format::w6;
namespace ports = harnessfs::platform::ports;
namespace ports_w6 = harnessfs::platform::ports::w6;
namespace store_w6 = harnessfs::store::w6;

using Byte = harnessfs::format::Byte;
using Bytes = harnessfs::format::Bytes;
using Digest256 = harnessfs::format::Digest256;
using Uuid = harnessfs::format::Uuid;
using PortErrc = ports::PortErrc;

#define REQUIRE(expr)                                                                     \
  do {                                                                                    \
    if (!(expr)) {                                                                        \
      throw std::runtime_error(std::string("REQUIRE failed: ") + #expr + " at line " +    \
                               std::to_string(__LINE__));                                 \
    }                                                                                     \
  } while (false)

Uuid make_uuid(std::uint8_t hi, std::uint8_t lo) noexcept {
  Uuid u{};
  u[0] = hi;
  u[1] = 0x55U;
  u[15] = lo;
  return u;
}

Digest256 make_digest(std::uint8_t tag) noexcept {
  Digest256 d{};
  for (std::size_t i = 0U; i != d.size(); ++i) d[i] = static_cast<Byte>((tag + i * 19U) & 0xFFU);
  return d;
}

Bytes make_pattern_bytes(std::size_t len, std::uint8_t seed) {
  Bytes out(len);
  for (std::size_t i = 0U; i != len; ++i) {
    out[i] = static_cast<Byte>((seed * 31U + i * 17U + (i >> 5U)) & 0xFFU);
  }
  return out;
}

struct TempDir {
  std::filesystem::path dir;
  explicit TempDir(std::string_view tag) {
    static std::atomic<std::uint64_t> seq{1U};
    dir = std::filesystem::temp_directory_path() /
          (std::string(tag) + "_" + std::to_string(::getpid()) + "_" +
           std::to_string(seq.fetch_add(1U)));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
  }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

// Exact GF(2^8) (poly 0x11D, alpha=0x02) reference ProductErasureCodecPort for T0 verification
class Gf256ProductCodec final : public ports_w6::ProductErasureCodecPort {
 public:
  Gf256ProductCodec() noexcept {
    std::uint16_t x = 1U;
    for (int i = 0; i < 255; ++i) {
      exp_[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(x);
      exp_[static_cast<std::size_t>(i + 255)] = static_cast<std::uint8_t>(x);
      log_[x] = static_cast<std::uint8_t>(i);
      x <<= 1U;
      if ((x & 0x100U) != 0U) x ^= ports_w6::kGf256IrreduciblePoly;
    }
  }

  std::uint8_t mul(std::uint8_t a, std::uint8_t b) const noexcept {
    if (a == 0U || b == 0U) return 0U;
    return exp_[static_cast<std::size_t>(log_[a]) + static_cast<std::size_t>(log_[b])];
  }
  std::uint8_t inv(std::uint8_t a) const noexcept {
    return a == 0U ? 0U : exp_[255U - static_cast<std::size_t>(log_[a])];
  }
  std::uint8_t pow_alpha(std::size_t j) const noexcept { return exp_[j % 255U]; }

  std::uint8_t axis_coeff(std::uint16_t k_i, std::uint16_t y_i, std::uint16_t x_i) const noexcept {
    if (y_i < k_i) return y_i == x_i ? 1U : 0U;
    if (y_i == k_i) return 1U;
    return pow_alpha(x_i);
  }

  ports::Result<ports::EncodedShardSet> encode(const ports::CodecGeometry&,
                                               std::span<const Byte>) const override {
    return ports::Result<ports::EncodedShardSet>::failure(PortErrc::unsupported_feature, "use w6");
  }
  ports::Result<Bytes> reconstruct(const ports::CodecGeometry&, std::size_t,
                                   std::span<const std::optional<Bytes>>) const override {
    return ports::Result<Bytes>::failure(PortErrc::unsupported_feature, "use w6");
  }
  ports::Result<Bytes> decode(const ports::CodecGeometry&, std::size_t,
                              std::span<const std::optional<Bytes>>) const override {
    return ports::Result<Bytes>::failure(PortErrc::unsupported_feature, "use w6");
  }
  ports::Result<ports::CodecVerifyResult> verify_stripe(
      const ports::CodecGeometry&, std::size_t,
      std::span<const std::optional<Bytes>>) const override {
    return ports::Result<ports::CodecVerifyResult>::failure(PortErrc::unsupported_feature,
                                                            "use w6");
  }

  ports::Result<ports_w6::ProductAxisMatrixV22> build_axis_matrix(
      std::uint8_t axis_index, std::uint8_t axis_bits, std::uint8_t axis_parity) const override {
    const auto s_i = static_cast<std::uint16_t>(1U << axis_bits);
    const auto p_i = static_cast<std::uint16_t>(axis_parity);
    if (s_i <= p_i) {
      return ports::Result<ports_w6::ProductAxisMatrixV22>::failure(PortErrc::invalid_argument,
                                                                    "s_i <= p_i");
    }
    const auto k_i = static_cast<std::uint16_t>(s_i - p_i);
    ports_w6::ProductAxisMatrixV22 m;
    m.axis_index = axis_index;
    m.s_i = s_i;
    m.k_i = k_i;
    m.p_i = p_i;
    m.replication_axis = fw6::is_replication_axis(axis_bits, axis_parity);
    m.parity_rows.resize(static_cast<std::size_t>(p_i) * k_i, 1U);
    if (p_i == 2U) {
      for (std::uint16_t j = 0U; j != k_i; ++j) m.parity_rows[k_i + j] = pow_alpha(j);
    }
    if (auto st = ports_w6::validate_product_axis_matrix_v22(m); !st) {
      return ports::Result<ports_w6::ProductAxisMatrixV22>::failure(st.error());
    }
    return ports::Result<ports_w6::ProductAxisMatrixV22>::success(std::move(m));
  }

  ports::Result<std::vector<Bytes>> encode_product_stripe(
      const fw6::ProductRaidGeometryV22& g, std::span<const Byte> logical_payload) const override {
    auto m = fw6::compute_product_geometry_metrics(g);
    if (!m) {
      return ports::Result<std::vector<Bytes>>::failure(PortErrc::invalid_argument, "bad HFPR");
    }
    const std::uint64_t cap = static_cast<std::uint64_t>(g.data_positions) * g.shard_bytes;
    if (logical_payload.empty() || logical_payload.size() > cap) {
      return ports::Result<std::vector<Bytes>>::failure(PortErrc::invalid_argument, "bad size");
    }

    std::vector<Bytes> shards(g.total_positions, Bytes(g.shard_bytes, 0U));
    std::array<std::uint16_t, fw6::kMaxProductDimensions> k_arr{}, s_arr{};
    for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
      s_arr[a] = static_cast<std::uint16_t>(1U << g.axis_bits[a]);
      k_arr[a] = static_cast<std::uint16_t>(s_arr[a] - g.axis_parity[a]);
    }

    // 1. Place systematic data symbols into disjoint physical positions flat_index(x)
    for (std::uint32_t di = 0U; di != g.data_positions; ++di) {
      std::array<std::uint16_t, fw6::kMaxProductDimensions> x{};
      std::uint32_t rem = di;
      for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
        x[a] = static_cast<std::uint16_t>(rem % k_arr[a]);
        rem /= k_arr[a];
      }
      const std::uint32_t fi = fw6::product_flat_index(x, g).value();
      const std::size_t off = static_cast<std::size_t>(di) * g.shard_bytes;
      if (off < logical_payload.size()) {
        const std::size_t n = std::min<std::size_t>(g.shard_bytes, logical_payload.size() - off);
        std::copy_n(logical_payload.begin() + static_cast<std::ptrdiff_t>(off), n,
                    shards[fi].begin());
      }
    }

    // 2. Encode each axis 0..d-1 sequentially (commutative parity-of-parities)
    for (std::uint8_t axis = 0U; axis != g.dimensions; ++axis) {
      std::uint32_t stride = 1U;
      for (std::uint8_t prev = 0U; prev != axis; ++prev) stride *= s_arr[prev];
      const std::uint32_t group_span = stride * s_arr[axis];
      for (std::uint32_t base = 0U; base < g.total_positions; base += group_span) {
        for (std::uint32_t inner = 0U; inner != stride; ++inner) {
          const std::uint32_t p_idx = base + inner + static_cast<std::uint32_t>(k_arr[axis]) * stride;
          std::fill(shards[p_idx].begin(), shards[p_idx].end(), 0U);
          for (std::uint16_t j = 0U; j != k_arr[axis]; ++j) {
            const auto& src = shards[base + inner + static_cast<std::uint32_t>(j) * stride];
            for (std::size_t b = 0U; b != g.shard_bytes; ++b) shards[p_idx][b] ^= src[b];
          }
          if (g.axis_parity[axis] == 2U) {
            const std::uint32_t q_idx =
                base + inner + static_cast<std::uint32_t>(k_arr[axis] + 1U) * stride;
            std::fill(shards[q_idx].begin(), shards[q_idx].end(), 0U);
            for (std::uint16_t j = 0U; j != k_arr[axis]; ++j) {
              const std::uint8_t c = pow_alpha(j);
              const auto& src = shards[base + inner + static_cast<std::uint32_t>(j) * stride];
              for (std::size_t b = 0U; b != g.shard_bytes; ++b) {
                shards[q_idx][b] ^= mul(c, src[b]);
              }
            }
          }
        }
      }
    }
    return ports::Result<std::vector<Bytes>>::success(std::move(shards));
  }

  std::optional<ports_w6::ProductReadCancelReason> evaluate_read_cancellation(
      const fw6::ProductRaidGeometryV22& g, std::span<const std::uint8_t> bitmap,
      bool requested_systematic_verified) const override {
    if (bitmap.size() != g.total_positions) return std::nullopt;
    std::array<std::uint16_t, fw6::kMaxProductDimensions> k_arr{}, s_arr{};
    for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
      s_arr[a] = static_cast<std::uint16_t>(1U << g.axis_bits[a]);
      k_arr[a] = static_cast<std::uint16_t>(s_arr[a] - g.axis_parity[a]);
    }

    auto all_systematic_present = [&](const std::vector<std::uint8_t>& bm) {
      for (std::uint32_t di = 0U; di != g.data_positions; ++di) {
        std::array<std::uint16_t, fw6::kMaxProductDimensions> x{};
        std::uint32_t rem = di;
        for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
          x[a] = static_cast<std::uint16_t>(rem % k_arr[a]);
          rem /= k_arr[a];
        }
        if (bm[fw6::product_flat_index(x, g).value()] == 0U) return false;
      }
      return true;
    };

    std::vector<std::uint8_t> peeled(bitmap.begin(), bitmap.end());
    if (all_systematic_present(peeled)) {
      return ports_w6::ProductReadCancelReason::systematic_verified;
    }
    if (requested_systematic_verified) return std::nullopt;

    // Iterative axis peeling simulation
    bool progress = true;
    while (progress) {
      progress = false;
      for (std::uint8_t axis = 0U; axis != g.dimensions; ++axis) {
        std::uint32_t stride = 1U;
        for (std::uint8_t prev = 0U; prev != axis; ++prev) stride *= s_arr[prev];
        const std::uint32_t group_span = stride * s_arr[axis];
        for (std::uint32_t base = 0U; base < g.total_positions; base += group_span) {
          for (std::uint32_t inner = 0U; inner != stride; ++inner) {
            std::uint32_t missing = 0U;
            for (std::uint16_t j = 0U; j != s_arr[axis]; ++j) {
              if (peeled[base + inner + j * stride] == 0U) ++missing;
            }
            if (missing > 0U && missing <= g.axis_parity[axis]) {
              for (std::uint16_t j = 0U; j != s_arr[axis]; ++j) {
                peeled[base + inner + j * stride] = 1U;
              }
              progress = true;
            }
          }
        }
      }
    }
    if (all_systematic_present(peeled)) {
      return ports_w6::ProductReadCancelReason::peeling_resolved;
    }

    // Bounded GF(2^8) residual full-rank check over D <= 64 systematic unknowns
    if (g.data_positions <= ports_w6::kMaxResidualSolverUnknowns) {
      std::vector<std::vector<std::uint8_t>> mat;
      for (std::uint32_t fi = 0U; fi != g.total_positions; ++fi) {
        if (bitmap[fi] == 0U) continue;
        mat.push_back(kronecker_row(g, k_arr, fi));
      }
      if (gf256_rank(mat, g.data_positions) == g.data_positions) {
        return ports_w6::ProductReadCancelReason::residual_full_rank_certified;
      }
    }
    return std::nullopt;
  }

  ports::Result<ports_w6::ProductDecodeResultV22> decode_product_stripe(
      const fw6::ProductRaidGeometryV22& g, std::uint64_t logical_bytes,
      const Digest256& expected_logical_digest, std::span<const Digest256> expected_leaves,
      std::span<const std::optional<Bytes>> surviving_shards, bool enable_residual_rank_solver,
      std::size_t max_residual_unknowns) const override {
    if (surviving_shards.size() != g.total_positions) {
      return ports::Result<ports_w6::ProductDecodeResultV22>::failure(PortErrc::invalid_argument,
                                                                      "bad surviving_shards size");
    }
    std::array<std::uint16_t, fw6::kMaxProductDimensions> k_arr{}, s_arr{};
    for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
      s_arr[a] = static_cast<std::uint16_t>(1U << g.axis_bits[a]);
      k_arr[a] = static_cast<std::uint16_t>(s_arr[a] - g.axis_parity[a]);
    }

    std::vector<std::optional<Bytes>> work(surviving_shards.begin(), surviving_shards.end());
    bool progress = true;
    while (progress) {
      progress = false;
      for (std::uint8_t axis = 0U; axis != g.dimensions; ++axis) {
        std::uint32_t stride = 1U;
        for (std::uint8_t prev = 0U; prev != axis; ++prev) stride *= s_arr[prev];
        const std::uint32_t group_span = stride * s_arr[axis];
        for (std::uint32_t base = 0U; base < g.total_positions; base += group_span) {
          for (std::uint32_t inner = 0U; inner != stride; ++inner) {
            std::vector<std::uint16_t> avail;
            std::vector<std::uint16_t> miss;
            for (std::uint16_t y = 0U; y != s_arr[axis]; ++y) {
              if (work[base + inner + y * stride].has_value()) avail.push_back(y);
              else miss.push_back(y);
            }
            if (!miss.empty() && miss.size() <= g.axis_parity[axis] && avail.size() >= k_arr[axis]) {
              if (recover_1d_line(k_arr[axis], s_arr[axis], g.shard_bytes, base, inner, stride,
                                  avail, work)) {
                progress = true;
              }
            }
          }
        }
      }
    }

    std::vector<std::uint8_t> bm(g.total_positions, 0U);
    for (std::uint32_t i = 0U; i != g.total_positions; ++i) bm[i] = work[i].has_value() ? 1U : 0U;

    bool all_data_ready = true;
    std::vector<Bytes> data_blocks(g.data_positions, Bytes(g.shard_bytes, 0U));
    for (std::uint32_t di = 0U; di != g.data_positions; ++di) {
      std::array<std::uint16_t, fw6::kMaxProductDimensions> x{};
      std::uint32_t rem = di;
      for (std::uint8_t a = 0U; a != g.dimensions; ++a) {
        x[a] = static_cast<std::uint16_t>(rem % k_arr[a]);
        rem /= k_arr[a];
      }
      const std::uint32_t fi = fw6::product_flat_index(x, g).value();
      if (work[fi].has_value()) data_blocks[di] = *work[fi];
      else all_data_ready = false;
    }

    ports_w6::ProductDecodeResultV22 out;
    if (!all_data_ready) {
      if (!enable_residual_rank_solver) {
        out.outcome = ports_w6::ResidualDecodeOutcome::unrecoverable_rank_deficient;
        return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
      }
      if (g.data_positions > max_residual_unknowns) {
        out.outcome = ports_w6::ResidualDecodeOutcome::solver_limit_exceeded;
        return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
      }
      if (!solve_kronecker_equations(g, k_arr, work, data_blocks)) {
        out.outcome = ports_w6::ResidualDecodeOutcome::unrecoverable_rank_deficient;
        return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
      }
      out.cancel_certificate = ports_w6::ProductReadCancelReason::residual_full_rank_certified;
    } else {
      out.cancel_certificate = evaluate_read_cancellation(g, bm, false);
    }

    Bytes full_logical;
    full_logical.reserve(static_cast<std::size_t>(g.data_positions) * g.shard_bytes);
    for (const auto& db : data_blocks) full_logical.insert(full_logical.end(), db.begin(), db.end());
    full_logical.resize(static_cast<std::size_t>(logical_bytes));

    if (fw6::compute_hfpx_logical_content_digest(full_logical) != expected_logical_digest) {
      out.outcome = ports_w6::ResidualDecodeOutcome::digest_mismatch;
      return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
    }
    auto reenc = encode_product_stripe(g, full_logical);
    if (!reenc) return ports::Result<ports_w6::ProductDecodeResultV22>::failure(reenc.error());
    if (!expected_leaves.empty()) {
      for (std::uint32_t fi = 0U; fi != g.total_positions; ++fi) {
        if (fw6::compute_hfpx_shard_leaf(fi, reenc.value()[fi]) != expected_leaves[fi]) {
          out.outcome = ports_w6::ResidualDecodeOutcome::digest_mismatch;
          return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
        }
      }
    }
    out.outcome = ports_w6::ResidualDecodeOutcome::recovered;
    out.logical_payload = std::move(full_logical);
    out.all_shards = std::move(reenc).value();
    return ports::Result<ports_w6::ProductDecodeResultV22>::success(std::move(out));
  }

  ports::Result<ports_w6::ProductRepairReadReport> plan_single_symbol_repair(
      const fw6::ProductRaidGeometryV22& g, std::uint32_t, std::span<const std::uint8_t>,
      bool known_zero_padded_tail) const override {
    auto m = fw6::compute_product_geometry_metrics(g);
    if (!m) {
      return ports::Result<ports_w6::ProductRepairReadReport>::failure(PortErrc::invalid_argument,
                                                                       "bad geometry");
    }
    const std::uint16_t r = m.value().r_repair;
    return ports::Result<ports_w6::ProductRepairReadReport>::success(
        ports_w6::ProductRepairReadReport{r, r, known_zero_padded_tail ? std::uint16_t{0} : r, 0U,
                                          0.0});
  }

 private:
  std::array<std::uint8_t, 512> exp_{};
  std::array<std::uint8_t, 256> log_{};

  std::vector<std::uint8_t> kronecker_row(
      const fw6::ProductRaidGeometryV22& g,
      const std::array<std::uint16_t, fw6::kMaxProductDimensions>& k_arr,
      std::uint32_t flat_idx) const {
    const auto y = store_w6::inverse_product_flat_coordinates(flat_idx, g).value();
    std::vector<std::uint8_t> row(g.data_positions, 1U);
    for (std::uint32_t di = 0U; di != g.data_positions; ++di) {
      std::uint32_t rem = di;
      std::uint8_t c = 1U;
      for (std::uint8_t a = 0U; a != g.dimensions && c != 0U; ++a) {
        const auto x_a = static_cast<std::uint16_t>(rem % k_arr[a]);
        rem /= k_arr[a];
        c = mul(c, axis_coeff(k_arr[a], y[a], x_a));
      }
      row[di] = c;
    }
    return row;
  }

  std::size_t gf256_rank(std::vector<std::vector<std::uint8_t>> mat, std::size_t cols) const {
    std::size_t r = 0U;
    for (std::size_t c = 0U; c != cols && r < mat.size(); ++c) {
      std::size_t piv = r;
      while (piv < mat.size() && mat[piv][c] == 0U) ++piv;
      if (piv == mat.size()) continue;
      std::swap(mat[r], mat[piv]);
      const std::uint8_t inv_p = inv(mat[r][c]);
      for (std::size_t j = c; j != cols; ++j) mat[r][j] = mul(mat[r][j], inv_p);
      for (std::size_t i = 0U; i != mat.size(); ++i) {
        if (i != r && mat[i][c] != 0U) {
          const std::uint8_t f = mat[i][c];
          for (std::size_t j = c; j != cols; ++j) mat[i][j] ^= mul(f, mat[r][j]);
        }
      }
      ++r;
    }
    return r;
  }

  bool solve_linear_shards(std::vector<std::vector<std::uint8_t>> a, std::vector<Bytes> rhs,
                           std::size_t unknowns, std::size_t shard_bytes,
                           std::vector<Bytes>& solved) const {
    if (a.size() < unknowns) return false;
    std::size_t r = 0U;
    for (std::size_t c = 0U; c != unknowns; ++c) {
      std::size_t piv = r;
      while (piv < a.size() && a[piv][c] == 0U) ++piv;
      if (piv == a.size()) return false;
      std::swap(a[r], a[piv]);
      std::swap(rhs[r], rhs[piv]);
      const std::uint8_t inv_p = inv(a[r][c]);
      for (std::size_t j = c; j != unknowns; ++j) a[r][j] = mul(a[r][j], inv_p);
      for (std::size_t b = 0U; b != shard_bytes; ++b) rhs[r][b] = mul(rhs[r][b], inv_p);
      for (std::size_t i = 0U; i != a.size(); ++i) {
        if (i != r && a[i][c] != 0U) {
          const std::uint8_t f = a[i][c];
          for (std::size_t j = c; j != unknowns; ++j) a[i][j] ^= mul(f, a[r][j]);
          for (std::size_t b = 0U; b != shard_bytes; ++b) rhs[i][b] ^= mul(f, rhs[r][b]);
        }
      }
      ++r;
    }
    // Overdetermined consistency check across extra equations
    for (std::size_t i = unknowns; i < a.size(); ++i) {
      for (std::size_t b = 0U; b != shard_bytes; ++b) {
        if (rhs[i][b] != 0U) return false;
      }
    }
    solved.assign(rhs.begin(), rhs.begin() + static_cast<std::ptrdiff_t>(unknowns));
    return true;
  }

  bool recover_1d_line(std::uint16_t k_i, std::uint16_t s_i, std::uint32_t shard_bytes,
                       std::uint32_t base, std::uint32_t inner, std::uint32_t stride,
                       const std::vector<std::uint16_t>& avail,
                       std::vector<std::optional<Bytes>>& work) const {
    std::vector<std::vector<std::uint8_t>> mat;
    std::vector<Bytes> rhs;
    for (std::size_t idx = 0U; idx != k_i; ++idx) {
      const std::uint16_t y = avail[idx];
      std::vector<std::uint8_t> row(k_i);
      for (std::uint16_t x = 0U; x != k_i; ++x) row[x] = axis_coeff(k_i, y, x);
      mat.push_back(std::move(row));
      rhs.push_back(*work[base + inner + y * stride]);
    }
    std::vector<Bytes> data_line;
    if (!solve_linear_shards(std::move(mat), std::move(rhs), k_i, shard_bytes, data_line)) {
      return false;
    }
    for (std::uint16_t y = 0U; y != s_arr_limit(s_i); ++y) {
      if (work[base + inner + y * stride].has_value()) continue;
      Bytes rec(shard_bytes, 0U);
      for (std::uint16_t x = 0U; x != k_i; ++x) {
        const std::uint8_t c = axis_coeff(k_i, y, x);
        if (c == 0U) continue;
        for (std::size_t b = 0U; b != shard_bytes; ++b) rec[b] ^= mul(c, data_line[x][b]);
      }
      work[base + inner + y * stride] = std::move(rec);
    }
    return true;
  }

  static std::uint16_t s_arr_limit(std::uint16_t s_i) noexcept { return s_i; }

  bool solve_kronecker_equations(
      const fw6::ProductRaidGeometryV22& g,
      const std::array<std::uint16_t, fw6::kMaxProductDimensions>& k_arr,
      const std::vector<std::optional<Bytes>>& work, std::vector<Bytes>& data_blocks) const {
    std::vector<std::vector<std::uint8_t>> mat;
    std::vector<Bytes> rhs;
    for (std::uint32_t fi = 0U; fi != g.total_positions; ++fi) {
      if (!work[fi].has_value()) continue;
      mat.push_back(kronecker_row(g, k_arr, fi));
      rhs.push_back(*work[fi]);
    }
    return solve_linear_shards(std::move(mat), std::move(rhs), g.data_positions, g.shard_bytes,
                               data_blocks);
  }
};

struct RecordingRaftLog final : ports::RaftLogPort {
  ports::AuthorityScope scope;
  std::vector<ports::RaftProposeRequest> proposed;
  std::uint64_t next_idx{1U};

  explicit RecordingRaftLog(ports::AuthorityScope s) : scope(s) {}
  ports::Status verify_read_barrier(const ports::AuthorityScope&, std::uint64_t) const override {
    return ports::Status::success();
  }
  ports::Status verify_quorum_proof(const ports::QuorumProof&, std::uint64_t) const override {
    return ports::Status::success();
  }
  bool is_leader(const ports::AuthorityScope& s) const noexcept override { return s == scope; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest& r) override {
    proposed.push_back(r);
    return ports::Result<ports::RaftProposeResult>::success({next_idx++, 1U, {}});
  }
  ports::Result<ports::RaftProgressSnapshot> current_progress(
      const ports::AuthorityScope& s) const override {
    return ports::Result<ports::RaftProgressSnapshot>::success(
        {s, ports::RaftRole::leader, 1U, next_idx, next_idx, 1U, true});
  }
  ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override {
    return next_idx;
  }
  ports::Result<ports::RaftLogIndex> submit_trust_command(
      const ports::AuthorityScope&, std::span<const Byte>) override {
    return ports::Result<ports::RaftLogIndex>::success(next_idx++);
  }
  ports::Result<ports::RaftLogIndex> submit_joint_config(
      const ports::AuthorityScope&, std::span<const Byte>) override {
    return ports::Result<ports::RaftLogIndex>::success(next_idx++);
  }
  ports::Result<harnessfs::format::QuorumCertV21> certify_quorum_cert(
      const ports::AuthorityScope&, const harnessfs::format::QuorumCertV21& c) override {
    return ports::Result<harnessfs::format::QuorumCertV21>::success(c);
  }
};

fw6::ProductRaidGeometryV22 make_geom(std::initializer_list<std::uint8_t> bits,
                                      std::initializer_list<std::uint8_t> parities,
                                      std::uint32_t shard_bytes = 4096U) {
  fw6::ProductRaidGeometryV22 g;
  g.dimensions = static_cast<std::uint8_t>(bits.size());
  g.shard_bytes = shard_bytes;
  std::size_t i = 0U;
  for (auto b : bits) g.axis_bits[i++] = b;
  i = 0U;
  for (auto p : parities) g.axis_parity[i++] = p;
  auto m = fw6::compute_product_geometry_metrics(g);
  REQUIRE(m.has_value());
  g.data_positions = m.value().data_positions;
  g.total_positions = m.value().total_positions;
  return g;
}

struct VoterRig {
  std::array<harnessfs::platform::crypto::Ed25519KeyPair, 3> keys;
  harnessfs::format::ResolvedVoterConfig resolved;

  VoterRig() {
    resolved.config_digest = make_digest(0xC7);
    for (std::size_t i = 0U; i != 3U; ++i) {
      std::array<Byte, 32> seed{};
      seed[0] = 0x91U;
      seed[1] = static_cast<Byte>(i + 1U);
      auto kp = harnessfs::platform::crypto::ed25519_from_seed(seed);
      REQUIRE(kp.has_value());
      keys[i] = std::move(kp).value();
      resolved.voters.push_back(
          harnessfs::format::QuorumVoterKey{i + 1U, 1U, keys[i].public_key, false});
    }
  }

  fw6::GcProofV21 make_retire_proof(const ports::AuthorityScope& scope,
                                    const Digest256& object_id, std::uint64_t obj_gen,
                                    const Digest256& layout_digest, std::uint64_t layout_epoch,
                                    const Uuid& dev_inc,
                                    harnessfs::format::QuorumPurposeTag tag =
                                        harnessfs::format::QuorumPurposeTag::
                                            gc_erase_v21_physical_layout) const {
    fw6::GcProofV21 p;
    p.cluster_epoch = scope.authority_epoch;
    p.frozen_seq = 10U;
    p.target_content_id = object_id;
    p.target_generation = obj_gen;
    p.grace_epoch = 1U;
    for (auto& f : p.ref_fences) {
      f.checked_at_sequence = 11U;
      f.references = 0U;
    }
    p.required_features = fw6::kProductOnlyMask;
    p.cluster_uuid = scope.cluster_uuid;
    p.authority_scope_id = scope.authority_scope_id;
    p.tombstone_seq = 12U;
    p.authority_config_digest = resolved.config_digest;
    std::array<Digest256, harnessfs::format::kGcReferenceFenceCount> inv{};
    for (std::size_t i = 0U; i != inv.size(); ++i) inv[i] = make_digest(static_cast<Byte>(0x50 + i));
    p.typed_fence_root =
        fw6::compute_gc_typed_fence_root_from_inventories_v21(p.frozen_seq, p.ref_fences, inv);
    p.blake3_proof = fw6::compute_gc_proof_v21_digest(p);

    harnessfs::format::QuorumCertV21 qc;
    qc.purpose_tag = tag;
    qc.cluster_uuid = scope.cluster_uuid;
    qc.cell_uuid = scope.cell_uuid;
    qc.authority_scope_id = scope.authority_scope_id;
    qc.authority_epoch = scope.authority_epoch;
    qc.raft_term = 2U;
    qc.committed_index = 15U;
    qc.config_epoch = 1U;
    qc.old_quorum_min = 2U;
    qc.old_config_digest = resolved.config_digest;
    if (tag == harnessfs::format::QuorumPurposeTag::gc_erase_v21_physical_layout) {
      p.layout_retire_ext = fw6::PhysicalLayoutRetireExtV22{layout_digest, layout_epoch, dev_inc};
      qc.target_digest = fw6::compute_gc_target_v22_physical_layout(
          scope.cell_uuid, *p.layout_retire_ext, p.blake3_proof);
    } else {
      qc.target_digest = fw6::compute_gc_target_v21_logical(
          scope.cluster_uuid, scope.authority_scope_id, p.tombstone_seq, p.blake3_proof);
    }
    for (std::size_t i = 0U; i != 3U; ++i) {
      auto s = harnessfs::format::sign_quorum_cert_entry(
          qc, i + 1U, 1U, harnessfs::format::kQuorumRoleOld,
          std::span<const Byte, 32>(keys[i].seed.data(), 32U));
      REQUIRE(s.has_value());
      qc.signers.push_back(s.value());
    }
    p.quorum_cert = std::move(qc);
    return p;
  }
};

struct StoreTestEnv {
  TempDir tmp{"hfs_w6_store"};
  ports::AuthorityScope scope{make_uuid(0x10, 1), make_uuid(0x20, 1), make_digest(0x30), 2U};
  Uuid dev_inc{make_uuid(0x77, 9)};
  std::array<Byte, 32> receipt_seed{};
  ports::Ed25519PublicKey receipt_pub{};
  VoterRig voters;
  RecordingRaftLog raft_log{scope};

  StoreTestEnv() {
    receipt_seed.fill(0x42U);
    auto kp = harnessfs::platform::crypto::ed25519_from_seed(receipt_seed);
    REQUIRE(kp.has_value());
    receipt_pub = kp.value().public_key;
  }

  store_w6::Wave6ProductStoreConfig make_cfg(std::size_t page_cap = 20480U) {
    store_w6::Wave6ProductStoreConfig cfg;
    cfg.w6_segment_directory = tmp.dir / "w6_seg";
    cfg.w6_index_directory = tmp.dir / "w6_idx";
    cfg.w6_locator_directory = tmp.dir / "w6_loc";
    cfg.authority_scope = scope;
    cfg.signer_node_id = 7U;
    cfg.signer_key_epoch = 1U;
    cfg.device_incarnation = dev_inc;
    cfg.local_receipt_seed = receipt_seed;
    cfg.local_receipt_public_key = receipt_pub;
    cfg.max_receipt_page_bytes = page_cap;
    cfg.base_target.local_signing_seed = receipt_seed;
    cfg.base_target.local_public_key = receipt_pub;
    cfg.base_target.raft_log = &raft_log;
    cfg.base_target.authority_scope = scope;
    cfg.base_target.old_voter_config = voters.resolved;
    return cfg;
  }
};

ports_w6::ProductLocatorCommitRootV22 stage_seal_and_build_root(
    store_w6::Wave6ProductLayoutStore& store, const ports::AuthorityScope& scope,
    const fw6::ProductRaidGeometryV22& geom, const Digest256& geom_id, const Digest256& obj_id,
    std::uint64_t obj_gen, std::uint64_t stripe_idx, std::uint64_t alloc_gen,
    std::span<const Byte> logical_bytes, const Gf256ProductCodec& codec,
    std::vector<fw6::ProductWriteReceiptV22>& receipts_out,
    fw6::HfpxContainerKind ckind = fw6::HfpxContainerKind::single_object,
    Digest256 packed_root = {}) {
  auto enc_shards = codec.encode_product_stripe(geom, logical_bytes);
  REQUIRE(enc_shards.has_value() && enc_shards.value().size() == geom.total_positions);

  std::vector<Digest256> leaves(geom.total_positions);
  for (std::uint32_t fi = 0U; fi != geom.total_positions; ++fi) {
    leaves[fi] = fw6::compute_hfpx_shard_leaf(fi, enc_shards.value()[fi]);
  }
  auto shard_mroot = store_w6::compute_hfpx_shard_merkle_root(leaves);
  REQUIRE(shard_mroot.has_value());

  fw6::ProductStripeLayoutV22 layout;
  layout.cluster_uuid = scope.cluster_uuid;
  layout.authority_scope_id = scope.authority_scope_id;
  layout.cell_uuid = scope.cell_uuid;
  layout.container_kind = ckind;
  layout.object_or_container_id = obj_id;
  layout.object_generation = obj_gen;
  layout.stripe_index = stripe_idx;
  layout.logical_offset = stripe_idx * static_cast<std::uint64_t>(geom.data_positions) * geom.shard_bytes;
  layout.logical_bytes = logical_bytes.size();
  layout.authority_epoch = scope.authority_epoch;
  layout.allocation_gen = alloc_gen;
  layout.layout_epoch = 1U;
  layout.placement_epoch = 1U;
  layout.geometry_id = geom_id;
  layout.logical_content_digest = fw6::compute_hfpx_logical_content_digest(logical_bytes);
  layout.packed_index_root = packed_root;
  layout.shard_merkle_root = shard_mroot.value();
  layout.placement_root = make_digest(0x81);
  layout.membership_root = make_digest(0x82);

  auto ldig = fw6::compute_hfpx_layout_digest(layout);
  REQUIRE(ldig.has_value());

  receipts_out.clear();
  receipts_out.reserve(geom.total_positions);
  for (std::uint32_t fi = 0U; fi != geom.total_positions; ++fi) {
    ports_w6::ProductShardAddressV22 addr{scope.cell_uuid, ldig.value(), fi, 1U, alloc_gen};
    REQUIRE(store.stage_product_shard(addr, geom, enc_shards.value()[fi]).ok());
    auto r = store.seal_product_shard(addr, geom, enc_shards.value()[fi]);
    REQUIRE(r.has_value());
    REQUIRE(r.value().version == fw6::kProductRaidV22Version);
    receipts_out.push_back(r.value());
  }

  auto rmroot = store_w6::compute_hfwr_receipt_set_merkle_root(
      ldig.value(), geom.total_positions, receipts_out);
  REQUIRE(rmroot.has_value());
  return ports_w6::ProductLocatorCommitRootV22{layout, ldig.value(), rmroot.value(),
                                               geom.total_positions};
}

void test_1_to_6d_coordinates_flat_65535_and_v20_header_isolation() {
  // 1..6D coordinate inversion + flat_index up to 65,535 (256x256) + HFWR v2.2 260 B wire checks
  const auto g1d = make_geom({3}, {2});
  const auto g2d_max = make_geom({8, 8}, {1, 1});
  const auto g3d = make_geom({2, 2, 2}, {1, 1, 1});
  const auto g4d = make_geom({2, 1, 1, 1}, {1, 1, 1, 1});
  const auto g5d = make_geom({1, 1, 1, 1, 1}, {1, 1, 1, 1, 1});
  const auto g6d = make_geom({1, 1, 1, 1, 1, 1}, {1, 1, 1, 1, 1, 1});

  REQUIRE(g2d_max.total_positions == 65536U);
  for (const std::uint32_t fi : {0U, 1U, 255U, 256U, 32768U, 65535U}) {
    auto c = store_w6::inverse_product_flat_coordinates(fi, g2d_max);
    REQUIRE(c.has_value());
    REQUIRE(fw6::product_flat_index(c.value(), g2d_max).value() == fi);
  }
  const auto c_max = store_w6::inverse_product_flat_coordinates(65535U, g2d_max).value();
  REQUIRE(c_max[0] == 255U && c_max[1] == 255U && c_max[2] == 0U);
  REQUIRE(!store_w6::inverse_product_flat_coordinates(65536U, g2d_max).has_value());

  for (const auto& g : {g1d, g3d, g4d, g5d, g6d}) {
    for (std::uint32_t fi = 0U; fi != g.total_positions; ++fi) {
      auto c = store_w6::inverse_product_flat_coordinates(fi, g);
      REQUIRE(c.has_value() && fw6::product_flat_index(c.value(), g).value() == fi);
    }
  }

  // Verify HFWR v2.2 exact 260 B payload / 276 B framed & strict minor=1 rejection
  std::array<Byte, 32> seed{};
  seed.fill(0x33U);
  auto kp = harnessfs::platform::crypto::ed25519_from_seed(seed).value();
  fw6::ProductWriteReceiptV22 r65k;
  r65k.cluster_uuid = make_uuid(0x10, 1);
  r65k.authority_scope_id = make_digest(0x30);
  r65k.cell_uuid = make_uuid(0x20, 1);
  r65k.layout_digest = make_digest(0x40);
  r65k.placement_epoch = 3U;
  r65k.flat_index = 65535U;
  r65k.axis_coordinates = c_max;
  r65k.shard_bytes = 4096U;
  r65k.shard_leaf_digest = make_digest(0x55);
  r65k.device_incarnation = make_uuid(0x77, 1);
  r65k.signer_node_id = 256U;
  r65k.signer_key_epoch = 1U;
  auto sr = fw6::sign_hfwr_v22(r65k, seed);
  REQUIRE(sr.has_value());
  auto enc = fw6::encode_hfwr_v22(sr.value());
  REQUIRE(enc.has_value() && enc.value().size() == fw6::kHfwrV22FrameSize);
  auto dec = fw6::decode_hfwr_v22_verified(enc.value(), kp.public_key);
  REQUIRE(dec.has_value() && dec.value().flat_index == 65535U);

  // Mutating minor version 2 -> 1 must fail closed with unsupported_feature
  Bytes minor1 = enc.value();
  minor1[6] = 1U;
  minor1[7] = 0U;
  REQUIRE(fw6::decode_hfwr_v22(minor1).error().code ==
          harnessfs::format::FormatErrc::unsupported_feature);

  // Verify v2.0 HFSP (124 B) / HFSR (224 B) path on Wave6ProductLayoutStore remains untouched
  StoreTestEnv env;
  auto store = store_w6::Wave6ProductLayoutStore::open(env.make_cfg()).value();
  const Bytes v20_data = make_pattern_bytes(512U, 0x19);
  harnessfs::format::PersistentHeaderV2 hdr{};
  hdr.version = harnessfs::format::kPersistentV2Version;
  hdr.cluster_uuid = env.scope.cluster_uuid;
  hdr.object_id = make_digest(0xA1);
  hdr.data_generation = 1U;
  hdr.extent_index = 0U;
  hdr.layout_epoch = 1U;
  hdr.k = 3U;
  hdr.m = 1U;
  hdr.shard_index = 0U;
  hdr.codec = harnessfs::format::Codec::xor_p;
  hdr.logical_length = static_cast<std::uint32_t>(v20_data.size() * 3U);
  hdr.payload_length = static_cast<std::uint32_t>(v20_data.size());
  {
    harnessfs::platform::crypto::Blake3Hasher h;
    h.update(v20_data);
    hdr.payload_blake3 = h.finalize();
  }
  hdr.required_format_features = harnessfs::format::kCommunityV2FullMask;
  REQUIRE(harnessfs::format::encode_persistent_v2(hdr).value().size() == 140U);  // 124 B + 16 B frame

  ports::StageShardRequest sreq{env.scope.cluster_uuid,
                                {hdr.object_id, 1U, 0U, 0U},
                                {make_uuid(0x81, 1), make_uuid(0x82, 1)},
                                hdr,
                                v20_data,
                                1U};
  REQUIRE(store->stage_shard(sreq).ok());
  auto sealed_v20 = store->seal_shard(sreq);
  REQUIRE(sealed_v20.has_value());
  REQUIRE(harnessfs::format::encode_receipt_v2(sealed_v20.value().receipt_v2).value().size() ==
          240U);
  auto read_v20 = store->read_shard({sreq.key, 1U, true});
  REQUIRE(read_v20.has_value() && read_v20.value().payload == v20_data);
}

void test_complete_nc_publication_paged_receipts_and_fencing() {
  StoreTestEnv env;
  Gf256ProductCodec codec;
  auto store = store_w6::Wave6ProductLayoutStore::open(env.make_cfg(8192U)).value();

  // Register 16x4 (N_c = 64; 64 * 276 = 17,664 B -> 3 pages at 8 KiB max_receipt_page_bytes!)
  const auto g64 = make_geom({4, 2}, {1, 1}, 4096U);
  auto gid64 = store->register_product_geometry(g64);
  REQUIRE(gid64.has_value());

  const Digest256 obj_id = make_digest(0xB1);
  const Bytes payload = make_pattern_bytes(45U * 4096U, 0x27);
  std::vector<fw6::ProductWriteReceiptV22> receipts;
  auto root1 = stage_seal_and_build_root(*store, env.scope, g64, gid64.value(), obj_id, 1U, 0U, 1U,
                                         payload, codec, receipts);

  // 1. Degraded publication (< N_c receipts, V22-GRILL-R2-13) MUST be rejected!
  std::vector<fw6::ProductWriteReceiptV22> degraded(receipts.begin(), receipts.end() - 1);
  auto deg_root = root1;
  deg_root.distinct_receipt_count = static_cast<std::uint32_t>(degraded.size());
  REQUIRE(!store->publish_product_locator_root(deg_root, degraded).ok());
  REQUIRE(!store->publish_product_locator_root(root1, degraded).ok());
  REQUIRE(!store->lookup_product_locator_root(obj_id, 1U, 0U).has_value());

  // 2. Coordinate mismatch & Merkle root tampering MUST be rejected!
  auto bad_coord_receipts = receipts;
  bad_coord_receipts[5].axis_coordinates[0] ^= 1U;
  REQUIRE(!store->publish_product_locator_root(root1, bad_coord_receipts).ok());

  auto bad_merkle_root = root1;
  bad_merkle_root.receipt_merkle_root[0] ^= 0xFFU;
  REQUIRE(store->publish_product_locator_root(bad_merkle_root, receipts).error().code ==
          PortErrc::checksum_mismatch);

  // 3. Complete 64-receipt publication succeeds, writes >= 3 bounded pages, and proposes <= 1 KiB to Raft!
  const std::size_t raft_before = env.raft_log.proposed.size();
  REQUIRE(store->publish_product_locator_root(root1, receipts).ok());
  REQUIRE(env.raft_log.proposed.size() == raft_before + 1U);
  const auto& last_raft = env.raft_log.proposed.back();
  REQUIRE(last_raft.opcode ==
          static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::product_locator_publish));
  REQUIRE(last_raft.body.size() <= 1024U);
  REQUIRE(store->receipt_page_count(root1.layout_digest) == 3U);

  // 4. Stale allocation_gen & obsolete authority_epoch rejection
  std::vector<fw6::ProductWriteReceiptV22> stale_gen_rcpts;
  auto root_same_gen = stage_seal_and_build_root(
      *store, env.scope, g64, gid64.value(), obj_id, 1U, 0U, 1U, make_pattern_bytes(4096U, 0x99),
      codec, stale_gen_rcpts);
  REQUIRE(store->publish_product_locator_root(root_same_gen, stale_gen_rcpts).error().code ==
          PortErrc::stale_epoch);

  store->set_authority_epoch(3U);
  std::vector<fw6::ProductWriteReceiptV22> old_ep_rcpts;
  auto root_old_ep = stage_seal_and_build_root(*store, env.scope, g64, gid64.value(),
                                               make_digest(0xB2), 1U, 0U, 1U,
                                               make_pattern_bytes(4096U, 0x44), codec, old_ep_rcpts);
  REQUIRE(store->publish_product_locator_root(root_old_ep, old_ep_rcpts).error().code ==
          PortErrc::stale_epoch);

  // 5. Cold restart reopen: paged HFWR v2.2 receipts, geometry, and root commitment survive intact!
  store.reset();
  auto reopened_cfg = env.make_cfg(8192U);
  reopened_cfg.authority_scope.authority_epoch = 3U;
  auto reopened = store_w6::Wave6ProductLayoutStore::open(std::move(reopened_cfg)).value();
  auto looked = reopened->lookup_product_locator_root(obj_id, 1U, 0U);
  REQUIRE(looked.has_value() && looked.value() == root1);
  auto loaded_rcpts = reopened->load_paged_receipts(root1.layout_digest);
  REQUIRE(loaded_rcpts.has_value() && loaded_rcpts.value().size() == 64U);
  REQUIRE(loaded_rcpts.value() == receipts);
}

void test_non_count_based_product_read_cancellation_v22_grill_r2_06() {
  StoreTestEnv env;
  Gf256ProductCodec codec;
  auto store = store_w6::Wave6ProductLayoutStore::open(env.make_cfg()).value();

  // 4x4 RAID-6/6: s_0=4, p_0=2 (k_0=2); s_1=4, p_1=2 (k_1=2) -> D = 4, N_c = 16
  const auto g4x4_66 = make_geom({2, 2}, {2, 2}, 4096U);
  REQUIRE(g4x4_66.data_positions == 4U && g4x4_66.total_positions == 16U);
  const auto gid = store->register_product_geometry(g4x4_66).value();

  const Digest256 obj_id = make_digest(0xC1);
  const Bytes logical = make_pattern_bytes(13000U, 0x61);
  std::vector<fw6::ProductWriteReceiptV22> receipts;
  const auto root = stage_seal_and_build_root(*store, env.scope, g4x4_66, gid, obj_id, 1U, 0U, 1U,
                                              logical, codec, receipts);
  REQUIRE(store->publish_product_locator_root(root, receipts).ok());

  auto fi_of = [&](std::uint16_t y0, std::uint16_t y1) {
    return fw6::product_flat_index({y0, y1, 0, 0, 0, 0}, g4x4_66).value();
  };

  // Case A: Main diagonal (0,0),(1,1),(2,2),(3,3) arrives FIRST (4 == D shards, rank == 3 < 4, det == 0!).
  // A count-based reader (>= D) would cancel after 4 shards and FAIL!
  // Coordinate-aware reader MUST continue to shard #5 (0,1), certify rank == 4, cancel remaining 11, and recover!
  std::vector<std::uint32_t> diag_first_order{
      fi_of(0, 0), fi_of(1, 1), fi_of(2, 2), fi_of(3, 3), fi_of(0, 1)};
  for (std::uint32_t fi = 0U; fi != 16U; ++fi) {
    if (std::find(diag_first_order.begin(), diag_first_order.end(), fi) == diag_first_order.end()) {
      diag_first_order.push_back(fi);
    }
  }
  auto rep_diag = store->read_product_stripe_hedged(
      store_w6::HedgedProductReadPlanV22{obj_id, 1U, 0U, diag_first_order, false, true}, codec);
  REQUIRE(rep_diag.has_value());
  REQUIRE(rep_diag.value().logical_payload == logical);
  REQUIRE(rep_diag.value().rank_deficient_ge_d_continuations == 1U);
  REQUIRE(rep_diag.value().valid_shards_used == 5U);
  REQUIRE(rep_diag.value().cancelled_inflight_reads == 11U);
  REQUIRE(rep_diag.value().cancel_reason.has_value());

  // Case B: If ONLY the 4 rank-deficient main-diagonal shards survive (remaining 12 unavailable),
  // read MUST fail closed with io_error (DATA_UNAVAILABLE), NEVER returning fabricated zeros!
  auto rep_only_diag = store->read_product_stripe_hedged(
      store_w6::HedgedProductReadPlanV22{obj_id, 1U, 0U, diag_first_order, false, true}, codec,
      [&](const ports_w6::ProductShardAddressV22& addr) -> ports::Result<Bytes> {
        const bool on_diag = addr.flat_index == fi_of(0, 0) || addr.flat_index == fi_of(1, 1) ||
                             addr.flat_index == fi_of(2, 2) || addr.flat_index == fi_of(3, 3);
        if (!on_diag) {
          return ports::Result<Bytes>::failure(PortErrc::not_found, "shard offline");
        }
        return store->read_product_shard(addr);
      });
  REQUIRE(!rep_only_diag.has_value() && rep_only_diag.error().code == PortErrc::io_error);

  // Case C: Stalled-peeling witness (0,0),(1,1),(2,3),(3,2) (4 == D shards, det = 0x05 != 0):
  // Cancels immediately at 4 shards via residual_full_rank_certified (12 hedged reads cancelled)!
  std::vector<std::uint32_t> det5_order{fi_of(0, 0), fi_of(1, 1), fi_of(2, 3), fi_of(3, 2)};
  for (std::uint32_t fi = 0U; fi != 16U; ++fi) {
    if (std::find(det5_order.begin(), det5_order.end(), fi) == det5_order.end()) {
      det5_order.push_back(fi);
    }
  }
  auto rep_det5 = store->read_product_stripe_hedged(
      store_w6::HedgedProductReadPlanV22{obj_id, 1U, 0U, det5_order, false, true}, codec);
  REQUIRE(rep_det5.has_value());
  REQUIRE(rep_det5.value().logical_payload == logical);
  REQUIRE(rep_det5.value().valid_shards_used == 4U);
  REQUIRE(rep_det5.value().rank_deficient_ge_d_continuations == 0U);
  REQUIRE(rep_det5.value().cancelled_inflight_reads == 12U);
  REQUIRE(rep_det5.value().cancel_reason ==
          ports_w6::ProductReadCancelReason::residual_full_rank_certified);

  // Case D: Tampered/corrupt shard bytes fail Merkle leaf check and do NOT count toward cancellation!
  auto rep_corrupt = store->read_product_stripe_hedged(
      store_w6::HedgedProductReadPlanV22{obj_id, 1U, 0U, det5_order, false, true}, codec,
      [&](const ports_w6::ProductShardAddressV22& addr) -> ports::Result<Bytes> {
        auto b = store->read_product_shard(addr);
        if (b && addr.flat_index == fi_of(0, 0)) b.value()[0] ^= 0xFFU;
        return b;
      });
  REQUIRE(rep_corrupt.has_value() && rep_corrupt.value().logical_payload == logical);
  REQUIRE(rep_corrupt.value().shards_probed > 4U);
}

void test_hfpc_packed_containers_mixed_geometry_restripe_and_staged_closures() {
  StoreTestEnv env;
  Gf256ProductCodec codec;
  auto store = store_w6::Wave6ProductLayoutStore::open(env.make_cfg()).value();

  const auto g1d_8 = make_geom({3}, {1}, 4096U);       // 1D 8-wide RAID-5 (D=7)
  const auto g2d_16 = make_geom({2, 2}, {2, 2}, 4096U); // 2D 4x4 RAID-6/6 (D=4)
  const auto g3d_64 = make_geom({2, 2, 2}, {1, 1, 1}, 4096U); // 3D 4x4x4 RAID-5^3 (D=27)
  const auto gid1 = store->register_product_geometry(g1d_8).value();
  const auto gid2 = store->register_product_geometry(g2d_16).value();
  const auto gid3 = store->register_product_geometry(g3d_64).value();

  // 1. Authenticated HFPC Packed Container (3 small extents in 1 COLD stripe, V22-GRILL-R2-12)
  const Digest256 cid = make_digest(0xD0);
  const Bytes ext0 = make_pattern_bytes(1500U, 0x11);
  const Bytes ext1 = make_pattern_bytes(2300U, 0x22);
  const Bytes ext2 = make_pattern_bytes(3100U, 0x33);
  Bytes packed_stripe(16384U, 0U);
  std::copy(ext0.begin(), ext0.end(), packed_stripe.begin() + 0);
  std::copy(ext1.begin(), ext1.end(), packed_stripe.begin() + 2048);
  std::copy(ext2.begin(), ext2.end(), packed_stripe.begin() + 5000);

  fw6::PackedContainerV22 hfpc;
  hfpc.container_id = cid;
  hfpc.stripe_capacity_bytes = 16384U;
  hfpc.entries = {
      {make_digest(0xE1), 1U, 0U, ext0.size(), 0U, fw6::compute_blob_cid_v2(ext0)},
      {make_digest(0xE2), 3U, 4096U, ext1.size(), 2048U, fw6::compute_blob_cid_v2(ext1)},
      {make_digest(0xE3), 2U, 0U, ext2.size(), 5000U, fw6::compute_blob_cid_v2(ext2)},
  };
  REQUIRE(store->persist_packed_container(hfpc).ok());
  const auto packed_root =
      fw6::compute_hfpx_packed_index_root(hfpc.entries, hfpc.stripe_capacity_bytes).value();

  std::vector<fw6::ProductWriteReceiptV22> hfpc_rcpts;
  const auto hfpc_commit = stage_seal_and_build_root(
      *store, env.scope, g2d_16, gid2, cid, 1U, 0U, 1U, packed_stripe, codec, hfpc_rcpts,
      fw6::HfpxContainerKind::packed_container_hfpc, packed_root);
  REQUIRE(store->publish_product_locator_root(hfpc_commit, hfpc_rcpts).ok());

  auto res1 = store->resolve_packed_extent(cid, 1U, 0U, make_digest(0xE2), 3U, 4096U, codec);
  REQUIRE(res1.has_value() && res1.value().payload == ext1);
  REQUIRE(store->live_packed_extent_references(cid) == 3U);

  // Physical retirement MUST fail with conflict while any HFPC packed extent remains live!
  const auto hfpc_retire_proof = env.voters.make_retire_proof(
      env.scope, cid, 1U, hfpc_commit.layout_digest, 1U, env.dev_inc);
  REQUIRE(store
              ->erase_physical_layout(
                  {{env.scope.cell_uuid, hfpc_commit.layout_digest, 0U, 1U, 1U}, hfpc_retire_proof})
              .error()
              .code == PortErrc::conflict);

  for (const auto& e : hfpc.entries) {
    REQUIRE(store->release_packed_extent_reference(cid, e.object_id, e.object_generation,
                                                   e.logical_offset)
                .ok());
  }
  REQUIRE(store->live_packed_extent_references(cid) == 0U);
  REQUIRE(store
              ->erase_physical_layout(
                  {{env.scope.cell_uuid, hfpc_commit.layout_digest, 0U, 1U, 1U}, hfpc_retire_proof})
              .ok());

  // 2. Mixed-geometry multi-stripe object + live restripe & old-layout-only HFGP v2.1 retirement!
  const Digest256 big_obj = make_digest(0xF0);
  const Bytes s0_bytes = make_pattern_bytes(9000U, 0x71);
  const Bytes s1_bytes = make_pattern_bytes(11000U, 0x72);
  const Bytes s2_bytes = make_pattern_bytes(15000U, 0x73);
  std::vector<fw6::ProductWriteReceiptV22> r0, r1_old, r2;
  const auto root_s0 = stage_seal_and_build_root(*store, env.scope, g1d_8, gid1, big_obj, 1U, 0U,
                                                 1U, s0_bytes, codec, r0);
  const auto root_s1_old = stage_seal_and_build_root(*store, env.scope, g2d_16, gid2, big_obj, 1U,
                                                     1U, 1U, s1_bytes, codec, r1_old);
  const auto root_s2 = stage_seal_and_build_root(*store, env.scope, g3d_64, gid3, big_obj, 1U, 2U,
                                                 1U, s2_bytes, codec, r2);
  REQUIRE(store->publish_product_locator_root(root_s0, r0).ok());
  REQUIRE(store->publish_product_locator_root(root_s1_old, r1_old).ok());
  REQUIRE(store->publish_product_locator_root(root_s2, r2).ok());

  Bytes expected_total = s0_bytes;
  expected_total.insert(expected_total.end(), s1_bytes.begin(), s1_bytes.end());
  expected_total.insert(expected_total.end(), s2_bytes.begin(), s2_bytes.end());

  auto mixed_rd = store->read_mixed_geometry_object(big_obj, 1U, 3U, codec);
  REQUIRE(mixed_rd.has_value() && mixed_rd.value() == expected_total);

  // Restripe stripe #1 from 4x4 (allocation_gen=1) -> 4x4x4 (allocation_gen=2)
  std::vector<fw6::ProductWriteReceiptV22> r1_new;
  const auto root_s1_new = stage_seal_and_build_root(*store, env.scope, g3d_64, gid3, big_obj, 1U,
                                                     1U, 2U, s1_bytes, codec, r1_new);
  REQUIRE(store->publish_product_locator_root(root_s1_new, r1_new).ok());

  // Logical GC proof (purpose_tag=2) MUST be rejected for physical layout retirement!
  const auto wrong_tag_proof = env.voters.make_retire_proof(
      env.scope, big_obj, 1U, root_s1_old.layout_digest, 1U, env.dev_inc,
      harnessfs::format::QuorumPurposeTag::gc_erase_v21_logical);
  REQUIRE(store
              ->erase_physical_layout(
                  {{env.scope.cell_uuid, root_s1_old.layout_digest, 0U, 1U, 1U}, wrong_tag_proof})
              .error()
              .code == PortErrc::permission_denied);

  // Physical layout GC proof (purpose_tag=6) retires ONLY root_s1_old while root_s1_new stays live!
  const auto s1_old_retire = env.voters.make_retire_proof(
      env.scope, big_obj, 1U, root_s1_old.layout_digest, 1U, env.dev_inc);
  REQUIRE(store
              ->erase_physical_layout(
                  {{env.scope.cell_uuid, root_s1_old.layout_digest, 0U, 1U, 1U}, s1_old_retire})
              .ok());
  REQUIRE(!store
               ->read_product_shard({env.scope.cell_uuid, root_s1_old.layout_digest, 0U, 1U, 1U})
               .has_value());
  REQUIRE(store->lookup_product_locator_root(big_obj, 1U, 1U).value() == root_s1_new);
  REQUIRE(store->read_mixed_geometry_object(big_obj, 1U, 3U, codec).value() == expected_total);

  // 3. Immutable Staged DAG Closure (BlobCID + HFDT v2.1 + HFCM v2.1)
  const Bytes file_blob = make_pattern_bytes(777U, 0x88);
  const Digest256 blob_cid = fw6::compute_blob_cid_v2(file_blob);
  const Bytes msg_blob = make_pattern_bytes(64U, 0x89);
  const Digest256 msg_cid = fw6::compute_blob_cid_v2(msg_blob);

  fw6::HfdtNodeV21 leaf_node;
  leaf_node.kind = fw6::HfdtNodeKind::entry;
  leaf_node.subtree_entries = 1U;
  leaf_node.name = {'R', 'E', 'A', 'D', 'M', 'E'};
  leaf_node.entry_kind = fw6::HfdtEntryKind::file;
  leaf_node.target_digest = blob_cid;
  const Digest256 tree_id = fw6::compute_hfdt_tree_id_v21(leaf_node).value();
  const Bytes tree_bytes = fw6::encode_hfdt_v21(leaf_node).value();

  fw6::CommitRecordV21 commit;
  commit.repository_id = make_uuid(0x99, 1);
  commit.tree_root = tree_id;
  commit.author_record = make_digest(0x12);
  commit.committer_record = make_digest(0x13);
  commit.authored_s = 1700000000;
  commit.committed_s = 1700000005;
  commit.message_object = msg_cid;
  const Digest256 commit_id = fw6::compute_hfcm_commit_id_v21(commit).value();
  const Bytes commit_bytes = fw6::encode_hfcm_v21(commit).value();

  REQUIRE(store
              ->stage_immutable_closure_object(
                  {store_w6::StagedClosureObjectKind::hfcm_commit_v21, commit_id, commit_bytes})
              .ok());
  // Missing tree_id / blob_cid / msg_cid MUST fail transitive closure sealing!
  REQUIRE(store->seal_immutable_closure(std::array<Digest256, 1>{commit_id}).error().code ==
          PortErrc::not_found);

  REQUIRE(store
              ->stage_immutable_closure_object(
                  {store_w6::StagedClosureObjectKind::hfdt_tree_v21, tree_id, tree_bytes})
              .ok());
  REQUIRE(store
              ->stage_immutable_closure_object(
                  {store_w6::StagedClosureObjectKind::blob_v2, blob_cid, file_blob})
              .ok());
  REQUIRE(store
              ->stage_immutable_closure_object(
                  {store_w6::StagedClosureObjectKind::blob_v2, msg_cid, msg_blob})
              .ok());

  auto sealed_closure = store->seal_immutable_closure(std::array<Digest256, 1>{commit_id});
  REQUIRE(sealed_closure.has_value() && sealed_closure.value().object_count == 4U);

  // Concurrent multithread read stress (TSan verification)
  std::atomic<bool> mt_failed{false};
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&]() {
      for (int iter = 0; iter < 8; ++iter) {
        auto r = store->read_mixed_geometry_object(big_obj, 1U, 3U, codec);
        if (!r.has_value() || r.value() != expected_total) mt_failed.store(true);
        auto c = store->read_sealed_closure_object(commit_id);
        if (!c.has_value() || c.value().payload != commit_bytes) mt_failed.store(true);
      }
    });
  }
  for (auto& th : threads) th.join();
  REQUIRE(!mt_failed.load());
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--verbose") verbose = true;
  }
  auto run = [&](const char* name, void (*fn)()) {
    fn();
    if (verbose) std::cout << "[HA-011] " << name << ": OK\n";
  };

  run("1_to_6d_coordinates_flat_65535_and_v20_header_isolation",
      test_1_to_6d_coordinates_flat_65535_and_v20_header_isolation);
  run("complete_nc_publication_paged_receipts_and_fencing",
      test_complete_nc_publication_paged_receipts_and_fencing);
  run("non_count_based_product_read_cancellation_v22_grill_r2_06",
      test_non_count_based_product_read_cancellation_v22_grill_r2_06);
  run("hfpc_packed_containers_mixed_geometry_restripe_and_staged_closures",
      test_hfpc_packed_containers_mixed_geometry_restripe_and_staged_closures);
  return 0;
}
