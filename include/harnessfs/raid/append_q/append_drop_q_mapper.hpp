#pragma once

#include <harnessfs/raid/append_q/append_drop_q_validator.hpp>
#include <harnessfs/raid/codec/axis_matrix_v22.hpp>
#include <harnessfs/raid/codec/product_erasure_codec.hpp>
#include <harnessfs/raid/layout/layout.hpp>
#include <harnessfs/raid/placement/product_placement.hpp>

#include <cstdint>
#include <span>
#include <vector>

namespace harnessfs::raid::append_q {

struct AppendDropQTransformOutputV22 {
  AppendDropQRelocationPlanV22 plan{};
  std::vector<Bytes> target_shards{};
  layout::CanonicalBinaryMerkleTreeV22 target_shard_merkle_tree{};
  layout::CanonicalBinaryMerkleTreeV22 target_placement_merkle_tree{};
  format::w6::ProductStripeLayoutV22 target_hfpx_layout{};
  Digest256 target_layout_digest{};
  layout::CompleteStripePublicationBundleV22 publication_bundle{};
};

// Executes an authenticated, zero-transplant APPEND_Q (RAID-5 -> RAID-6) or
// DROP_Q (RAID-6 -> RAID-5) stripe transformation:
//   - Enforces all 6 conditions (failing closed with E_APPEND_Q_INELIGIBLE if
//     compact-stride equivalence, zero-tail check, or Merkle proof fails!)
//   - Copies stationary systematic data coordinates & relocates P/PP parity
//     shards along the injective source_flat -> target_flat map
//   - Synthesizes certified canonical all-zero data shards on DROP_Q
//   - Incrementally computes all newly added Q / PQ / QP / QQ parity planes
//     over GF(2^8) (0x11D, alpha=0x02) via dedicated uint16_t ProductAxisMatrixV22
//   - Mints a fresh index-bound shard_leaf Merkle tree, bumps allocation_gen
//     strictly > source_layout.allocation_gen, seals all N_c target shards, and
//     verifies all N_c fresh target-bound HFWR v2.2 receipts!
[[nodiscard]] platform::ports::Result<AppendDropQTransformOutputV22>
execute_append_or_drop_q_stripe_transform(
    const geometry::ProductGeometryDescriptor& source_geometry,
    const geometry::ProductGeometryDescriptor& target_geometry,
    const format::w6::ProductStripeLayoutV22& source_layout,
    std::span<const Bytes> source_shards,
    std::span<const layout::MerkleInclusionProofV22> source_shard_proofs,
    const layout::LiveStripeFreshnessContext& target_freshness,
    std::uint64_t target_layout_epoch, std::uint32_t pg_index,
    const placement::OrthogonalDomainPlacementResolverV22& placement_resolver,
    const layout::NodeReceiptSignerRegistry& signer_registry,
    layout::PagedProductLayoutStoreV22& target_store);

}  // namespace harnessfs::raid::append_q
