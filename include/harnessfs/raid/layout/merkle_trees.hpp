#pragma once

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace harnessfs::raid::layout {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;

enum class MerkleTreeDomainKind : std::uint8_t {
  shard_merkle = 1,      // Leaves: HFPX-SHARD-v2.2, Nodes: HFPX-NODE-v2.2
  placement_merkle = 2,  // Leaves: HFPX-PLACE-v2.2, Nodes: HFPX-PNODE-v2.2
  receipt_merkle = 3,    // Leaves: BLAKE3(HFWR-v2.2 frame), Nodes: HFPX-NODE-v2.2
};

struct MerkleInclusionProofV22 {
  MerkleTreeDomainKind domain{MerkleTreeDomainKind::shard_merkle};
  std::uint32_t leaf_index{0U};
  std::uint32_t total_leaves{0U};
  Digest256 leaf_digest{};
  std::vector<Digest256> sibling_digests{};

  friend bool operator==(const MerkleInclusionProofV22&,
                         const MerkleInclusionProofV22&) = default;
};

class CanonicalBinaryMerkleTreeV22 final {
 public:
  CanonicalBinaryMerkleTreeV22() = default;

  [[nodiscard]] static platform::ports::Result<CanonicalBinaryMerkleTreeV22>
  from_leaves(MerkleTreeDomainKind domain,
              std::span<const Digest256> power_of_two_leaves);

  [[nodiscard]] static platform::ports::Result<CanonicalBinaryMerkleTreeV22>
  from_shard_payloads(const geometry::ProductGeometryDescriptor& geometry,
                      std::span<const Bytes> encoded_shards);

  [[nodiscard]] static platform::ports::Result<CanonicalBinaryMerkleTreeV22>
  from_placement_targets(
      const geometry::ProductGeometryDescriptor& geometry,
      std::span<const platform::ports::w6::ProductShardPlacementTargetV22>
          targets);

  [[nodiscard]] static platform::ports::Result<CanonicalBinaryMerkleTreeV22>
  from_encoded_receipt_frames(std::uint32_t expected_total_positions,
                              std::span<const Bytes> ordered_hfwr_frames);

  [[nodiscard]] MerkleTreeDomainKind domain() const noexcept { return domain_; }
  [[nodiscard]] std::uint32_t leaf_count() const noexcept {
    return levels_.empty() ? 0U : static_cast<std::uint32_t>(levels_[0].size());
  }
  [[nodiscard]] std::size_t height() const noexcept {
    return levels_.empty() ? 0U : levels_.size() - 1U;
  }
  [[nodiscard]] const Digest256& root() const noexcept { return root_; }
  [[nodiscard]] const std::vector<Digest256>& leaves() const noexcept {
    return levels_[0];
  }

  [[nodiscard]] platform::ports::Result<MerkleInclusionProofV22>
  build_inclusion_proof(std::uint32_t leaf_index) const;

  [[nodiscard]] static bool verify_inclusion_proof(
      const MerkleInclusionProofV22& proof,
      const Digest256& expected_root) noexcept;

 private:
  MerkleTreeDomainKind domain_{MerkleTreeDomainKind::shard_merkle};
  std::vector<std::vector<Digest256>> levels_{};
  Digest256 root_{};
};

// Computes the canonical HFWR receipt leaf digest for flat_index:
// BLAKE3(framed_hfwr_v22_bytes).
[[nodiscard]] Digest256 compute_hfwr_receipt_leaf_digest(
    std::span<const Byte> framed_hfwr_v22) noexcept;

}  // namespace harnessfs::raid::layout
