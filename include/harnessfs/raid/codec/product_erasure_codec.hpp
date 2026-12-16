#pragma once

#include <harnessfs/platform/ports/w6/product_erasure_codec_port.hpp>
#include <harnessfs/raid/codec/axis_matrix_v22.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::raid::codec {

class ProductErasureCodecV22 final
    : public platform::ports::w6::ProductErasureCodecPort {
 public:
  explicit ProductErasureCodecV22(
      ProductCodecBackendMode backend_mode =
          ProductCodecBackendMode::simd_or_isal,
      std::size_t max_decode_scratch_bytes =
          2U * 16U * 1024U * 1024U + 4096U) noexcept
      : backend_mode_(backend_mode),
        max_decode_scratch_bytes_(max_decode_scratch_bytes) {}

  ~ProductErasureCodecV22() override = default;

  [[nodiscard]] ProductCodecBackendMode backend_mode() const noexcept {
    return backend_mode_;
  }

  // --- Wave-6 ProductErasureCodecPort (PLT-013) ---
  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::ProductAxisMatrixV22>
  build_axis_matrix(std::uint8_t axis_index, std::uint8_t axis_bits,
                    std::uint8_t axis_parity) const override;

  [[nodiscard]] platform::ports::Result<std::vector<Bytes>>
  encode_product_stripe(const format::w6::ProductRaidGeometryV22& geometry,
                        std::span<const Byte> logical_payload) const override;

  // Encodes a full HFPR product stripe executing axes in any caller-specified
  // permutation of {0 .. d-1} (used to prove 6! = 720-way parity-of-parity
  // commutativity invariance in R-03).
  [[nodiscard]] platform::ports::Result<std::vector<Bytes>>
  encode_product_stripe_with_order(
      const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const Byte> logical_payload,
      std::span<const std::uint8_t> axis_order) const;

  // Encodes an in-memory multi-D tensor into a single contiguous flat buffer
  // (N_c * shard_bytes bytes, indexed by flat_index * shard_bytes) along any
  // caller-specified axis permutation (zero per-shard/per-fiber heap churn).
  [[nodiscard]] platform::ports::Result<Bytes>
  encode_flat_tensor_with_order(
      std::span<const std::uint16_t> sides,
      std::span<const std::uint8_t> parities, std::size_t shard_bytes,
      std::span<const Byte> logical_payload,
      std::span<const std::uint8_t> axis_order) const;

  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::ProductDecodeResultV22>
  decode_product_stripe(
      const format::w6::ProductRaidGeometryV22& geometry,
      std::uint64_t logical_bytes,
      const format::Digest256& expected_logical_content_digest,
      std::span<const format::Digest256> expected_shard_leaves,
      std::span<const std::optional<Bytes>> surviving_shards,
      bool enable_residual_rank_solver = true,
      std::size_t max_residual_unknowns =
          platform::ports::w6::kMaxResidualSolverUnknowns) const override;

  [[nodiscard]] std::optional<platform::ports::w6::ProductReadCancelReason>
  evaluate_read_cancellation(
      const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const std::uint8_t> surviving_flat_bitmap,
      bool requested_systematic_verified) const override;

  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::ProductRepairReadReport>
  plan_single_symbol_repair(
      const format::w6::ProductRaidGeometryV22& geometry,
      std::uint32_t erased_flat_index,
      std::span<const std::uint8_t> surviving_flat_bitmap,
      bool known_zero_padded_tail = false) const override;

  // --- Base ErasureCodecPort (PLT-011) ---
  [[nodiscard]] platform::ports::Result<platform::ports::EncodedShardSet>
  encode(const platform::ports::CodecGeometry& geometry,
         std::span<const Byte> logical_payload) const override;

  [[nodiscard]] platform::ports::Result<Bytes> reconstruct(
      const platform::ports::CodecGeometry& geometry, std::size_t logical_size,
      std::span<const std::optional<Bytes>> shards) const override;

  [[nodiscard]] platform::ports::Result<Bytes> decode(
      const platform::ports::CodecGeometry& geometry, std::size_t logical_size,
      std::span<const std::optional<Bytes>> shards) const override;

  [[nodiscard]] platform::ports::Result<platform::ports::CodecVerifyResult>
  verify_stripe(const platform::ports::CodecGeometry& geometry,
                std::size_t logical_size,
                std::span<const std::optional<Bytes>> shards) const override;

 private:
  ProductCodecBackendMode backend_mode_{ProductCodecBackendMode::simd_or_isal};
  std::size_t max_decode_scratch_bytes_{2U * 16U * 1024U * 1024U + 4096U};
};

}  // namespace harnessfs::raid::codec
