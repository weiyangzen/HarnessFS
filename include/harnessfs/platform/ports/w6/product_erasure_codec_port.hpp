#pragma once

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/erasure_codec_port.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::platform::ports::w6 {

inline constexpr std::uint16_t kGf256IrreduciblePoly = 0x011DU;
inline constexpr std::uint8_t kGf256PrimitiveAlpha = 0x02U;
inline constexpr std::size_t kMaxResidualSolverUnknowns = 64U;
inline constexpr std::size_t kMaxIsalTableBytes = 2U * 255U * 32U;

// Dedicated uint16_t Wave-6 Matrix ABI (prohibiting legacy uint8_t narrowing where s_i == 256 wraps to 0).
struct ProductAxisMatrixV22 {
  std::uint8_t axis_index{0}, field_id{1}, matrix_id{1};
  std::uint16_t s_i{0}, k_i{0}, p_i{0};
  bool replication_axis{false};
  std::vector<Byte> parity_rows{}, isal_gftbls{};
  friend bool operator==(const ProductAxisMatrixV22&, const ProductAxisMatrixV22&) = default;
};

[[nodiscard]] inline Status validate_product_axis_matrix_v22(const ProductAxisMatrixV22& m) {
  if (m.axis_index >= format::w6::kMaxProductDimensions || m.field_id != 1U || m.matrix_id != 1U ||
      (m.p_i != 1U && m.p_i != 2U) || m.s_i < 2U || m.s_i > 256U || (m.s_i & (m.s_i - 1U)) != 0U ||
      m.s_i <= m.p_i || m.k_i != static_cast<std::uint16_t>(m.s_i - m.p_i))
    return Status::failure(PortErrc::invalid_argument, "invalid ProductAxisMatrixV22 dimensions");
  if ((m.p_i == 1U && (m.k_i < 1U || m.k_i > 255U)) || (m.p_i == 2U && (m.k_i < 2U || m.k_i > 254U)))
    return Status::failure(PortErrc::invalid_argument, "k_i exceeds GF(2^8) MDS bound");
  if (m.replication_axis != (m.s_i == 2U && m.p_i == 1U))
    return Status::failure(PortErrc::invalid_argument, "replication_axis honesty flag mismatch");
  if (!m.parity_rows.empty() && m.parity_rows.size() != static_cast<std::size_t>(m.p_i) * m.k_i)
    return Status::failure(PortErrc::invalid_argument, "parity_rows byte length mismatch");
  if (m.isal_gftbls.size() > kMaxIsalTableBytes)
    return Status::failure(PortErrc::invalid_argument, "isal_gftbls exceeds maximum table size");
  return Status::success();
}

enum class ResidualDecodeOutcome : std::uint8_t {
  recovered = 0, unrecoverable_rank_deficient = 1, solver_limit_exceeded = 2, digest_mismatch = 3,
};
enum class ProductReadCancelReason : std::uint8_t {
  systematic_verified = 1, peeling_resolved = 2, residual_full_rank_certified = 3,
};

struct ProductRepairReadReport {
  std::uint16_t r_theoretical_min{}, r_selected_axis{}, actual_io_reads{};
  std::uint8_t selected_axis{};
  double t_repair_min_sec{0.0};
  friend bool operator==(const ProductRepairReadReport&, const ProductRepairReadReport&) = default;
};

struct ProductDecodeResultV22 {
  ResidualDecodeOutcome outcome{ResidualDecodeOutcome::unrecoverable_rank_deficient};
  Bytes logical_payload{};
  std::vector<Bytes> all_shards{};
  std::optional<ProductReadCancelReason> cancel_certificate{};
  friend bool operator==(const ProductDecodeResultV22&, const ProductDecodeResultV22&) = default;
};

class ProductErasureCodecPort : public ErasureCodecPort {
 public:
  ~ProductErasureCodecPort() override = default;
  [[nodiscard]] virtual Result<ProductAxisMatrixV22> build_axis_matrix(
      std::uint8_t axis_index, std::uint8_t axis_bits, std::uint8_t axis_parity) const = 0;
  [[nodiscard]] virtual Result<std::vector<Bytes>> encode_product_stripe(
      const format::w6::ProductRaidGeometryV22& geometry, std::span<const Byte> logical_payload) const = 0;
  [[nodiscard]] virtual Result<ProductDecodeResultV22> decode_product_stripe(
      const format::w6::ProductRaidGeometryV22& geometry, std::uint64_t logical_bytes,
      const Digest256& expected_logical_content_digest, std::span<const Digest256> expected_shard_leaves,
      std::span<const std::optional<Bytes>> surviving_shards, bool enable_residual_rank_solver = true,
      std::size_t max_residual_unknowns = kMaxResidualSolverUnknowns) const = 0;
  [[nodiscard]] virtual std::optional<ProductReadCancelReason> evaluate_read_cancellation(
      const format::w6::ProductRaidGeometryV22& geometry, std::span<const std::uint8_t> surviving_flat_bitmap,
      bool requested_systematic_verified) const = 0;
  [[nodiscard]] virtual Result<ProductRepairReadReport> plan_single_symbol_repair(
      const format::w6::ProductRaidGeometryV22& geometry, std::uint32_t erased_flat_index,
      std::span<const std::uint8_t> surviving_flat_bitmap, bool known_zero_padded_tail = false) const = 0;
};

}  // namespace harnessfs::platform::ports::w6
