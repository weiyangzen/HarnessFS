#pragma once

#include <harnessfs/platform/ports/w6/product_erasure_codec_port.hpp>
#include <harnessfs/raid/codec/product_codec.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::raid::repair {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;

struct DeployedDecoderProfile {
  bool enable_residual_rank_solver{true};
  std::size_t max_residual_unknowns{
      platform::ports::w6::kMaxResidualSolverUnknowns};  // <= 64
  codec::ProductCodecBackendMode backend_mode{
      codec::ProductCodecBackendMode::simd_or_isal};

  friend constexpr bool operator==(const DeployedDecoderProfile&,
                                   const DeployedDecoderProfile&) = default;
};

struct MaskRecoverabilityReport {
  bool recoverable_by_peeling{false};
  bool recoverable_by_deployed_profile{false};
  platform::ports::w6::ResidualDecodeOutcome outcome{
      platform::ports::w6::ResidualDecodeOutcome::unrecoverable_rank_deficient};
  std::size_t initial_missing_count{0U};
  std::size_t stalled_unknown_count{0U};
  std::size_t residual_matrix_equations{0U};
  std::size_t residual_matrix_rank{0U};
  std::optional<platform::ports::w6::ProductReadCancelReason> cancel_reason{};

  friend constexpr bool operator==(const MaskRecoverabilityReport&,
                                   const MaskRecoverabilityReport&) = default;
};

struct ExhaustiveStoppingSetAudit {
  std::uint64_t masks_checked{0ULL};
  std::uint32_t min_peeling_stopping_set{0U};
  std::uint32_t expected_d_min{0U};
  double exact_p50{0.0};
  std::vector<std::uint64_t> unrecoverable_by_weight{};

  friend bool operator==(const ExhaustiveStoppingSetAudit&,
                         const ExhaustiveStoppingSetAudit&) = default;
};

class PeelingAndResidualDecoder final {
 public:
  explicit PeelingAndResidualDecoder(
      DeployedDecoderProfile profile = {}) noexcept
      : profile_(profile) {}

  [[nodiscard]] const DeployedDecoderProfile& profile() const noexcept {
    return profile_;
  }

  // Full-contract deployed Product-RAID stripe decoder (V22-GRILL-R2-04/05):
  //   1. Pre-decode surviving shard Merkle leaf verification (if leaves supplied)
  //   2. Iterative multi-axis line peeling (1 <= missing <= p_i)
  //   3. Bounded residual GF(2^8) (0x11D, alpha=0x02) linear solver
  //      H_res * u = s_res (max_unknowns <= 64) with deterministic pivoted
  //      Gauss-Jordan elimination, full column rank check (rank == |U|), and
  //      overdetermined parity syndrome consistency check across all B_shard bytes
  //   4. Post-decode shard_leaf + canonical zero-padding + logical_content_digest
  //      verification
  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::ProductDecodeResultV22>
  decode_stripe(
      const geometry::ProductGeometryDescriptor& geometry,
      std::uint64_t logical_bytes,
      const Digest256& expected_logical_content_digest,
      std::span<const Digest256> expected_shard_leaves,
      std::span<const std::optional<Bytes>> surviving_shards,
      std::optional<DeployedDecoderProfile> override_profile =
          std::nullopt) const;

  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::ProductDecodeResultV22>
  decode_stripe(
      const format::w6::ProductRaidGeometryV22& wire_geometry,
      std::uint64_t logical_bytes,
      const Digest256& expected_logical_content_digest,
      std::span<const Digest256> expected_shard_leaves,
      std::span<const std::optional<Bytes>> surviving_shards,
      std::optional<DeployedDecoderProfile> override_profile =
          std::nullopt) const;

  // Evaluates whether a physical surviving-shard bitmap (1 = present, 0 = erased)
  // is recoverable strictly under the deployed decoder profile (used by read
  // cancellation and HRAID-005 fault-domain scenario mask admission).
  [[nodiscard]] platform::ports::Result<MaskRecoverabilityReport>
  evaluate_mask_recoverability(
      const geometry::ProductGeometryDescriptor& geometry,
      std::span<const std::uint8_t> surviving_flat_bitmap,
      std::optional<DeployedDecoderProfile> override_profile =
          std::nullopt) const;

  // Non-count-based hedged read cancellation rule (V22-GRILL-R2-06):
  // NEVER cancels on surviving shard count >= D; cancels ONLY on:
  //   (a) all requested systematic shards verified present,
  //   (b) iterative peeling resolving all requested data coordinates, or
  //   (c) residual solver confirming a full-column-rank decoding certificate.
  [[nodiscard]] std::optional<platform::ports::w6::ProductReadCancelReason>
  evaluate_hedged_read_cancellation(
      const geometry::ProductGeometryDescriptor& geometry,
      std::span<const std::uint8_t> verified_flat_bitmap,
      bool requested_systematic_already_verified = false,
      std::span<const std::uint32_t> requested_data_indices = {},
      std::optional<DeployedDecoderProfile> override_profile =
          std::nullopt) const;

 private:
  DeployedDecoderProfile profile_{};
};

// Exhaustively evaluates all (2^{N_c} - 1) nonempty erasure masks (for small
// cubes N_c <= 20, e.g., 4x4 5/5, 5/6, 6/6 and 2x2x2 = 196,860 masks) using
// hardware bitmask peeling and bisects exact binomial survival root p_50.
[[nodiscard]] platform::ports::Result<ExhaustiveStoppingSetAudit>
run_exhaustive_peeling_stopping_set_audit(
    const geometry::ProductGeometryDescriptor& geometry);

}  // namespace harnessfs::raid::repair
