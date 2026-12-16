#include <harnessfs/raid/layout/merkle_trees.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/raid/geometry/checked_math.hpp>

#include <utility>

namespace harnessfs::raid::layout {

namespace {

using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::w6::ProductShardPlacementTargetV22;

Digest256 combine_merkle_parent_for_domain(MerkleTreeDomainKind domain,
                                           std::uint16_t level,
                                           std::uint32_t parent_index,
                                           const Digest256& left,
                                           const Digest256& right) noexcept {
  if (domain == MerkleTreeDomainKind::placement_merkle) {
    return format::w6::compute_hfpx_placement_parent(level, parent_index, left,
                                                     right);
  }
  return format::w6::compute_hfpx_merkle_parent(level, parent_index, left,
                                                right);
}

}  // namespace

Digest256 compute_hfwr_receipt_leaf_digest(
    std::span<const Byte> framed_hfwr_v22) noexcept {
  return platform::crypto::blake3_256(framed_hfwr_v22);
}

Result<CanonicalBinaryMerkleTreeV22> CanonicalBinaryMerkleTreeV22::from_leaves(
    MerkleTreeDomainKind domain,
    std::span<const Digest256> power_of_two_leaves) {
  const std::size_t n = power_of_two_leaves.size();
  if (n < 2U || n > geometry::kMaxSingleCellProductNodes ||
      !geometry::is_power_of_two_u64(n)) {
    return Result<CanonicalBinaryMerkleTreeV22>::failure(
        PortErrc::invalid_argument,
        "Product-RAID Merkle tree requires power-of-two leaf count in [2..65536]");
  }

  CanonicalBinaryMerkleTreeV22 tree{};
  tree.domain_ = domain;
  tree.levels_.emplace_back(power_of_two_leaves.begin(),
                            power_of_two_leaves.end());

  std::uint16_t level = 1U;
  while (tree.levels_.back().size() > 1U) {
    const auto& cur = tree.levels_.back();
    const std::size_t next_sz = cur.size() / 2U;
    std::vector<Digest256> next(next_sz);
    for (std::size_t p = 0U; p != next_sz; ++p) {
      next[p] = combine_merkle_parent_for_domain(
          domain, level, static_cast<std::uint32_t>(p), cur[2U * p],
          cur[2U * p + 1U]);
    }
    tree.levels_.push_back(std::move(next));
    ++level;
  }

  tree.root_ = tree.levels_.back().front();
  return Result<CanonicalBinaryMerkleTreeV22>::success(std::move(tree));
}

Result<CanonicalBinaryMerkleTreeV22>
CanonicalBinaryMerkleTreeV22::from_shard_payloads(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const Bytes> encoded_shards) {
  const std::uint32_t n_c = geometry.total_positions();
  const std::uint32_t b_shard = geometry.shard_bytes();
  if (encoded_shards.size() != n_c) {
    return Result<CanonicalBinaryMerkleTreeV22>::failure(
        PortErrc::invalid_argument, "encoded_shards count != N_c");
  }
  std::vector<Digest256> leaves(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    if (encoded_shards[f].size() != b_shard) {
      return Result<CanonicalBinaryMerkleTreeV22>::failure(
          PortErrc::invalid_argument, "shard payload size != B_shard");
    }
    leaves[f] = format::w6::compute_hfpx_shard_leaf(f, encoded_shards[f]);
  }
  return from_leaves(MerkleTreeDomainKind::shard_merkle, leaves);
}

Result<CanonicalBinaryMerkleTreeV22>
CanonicalBinaryMerkleTreeV22::from_placement_targets(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const ProductShardPlacementTargetV22> targets) {
  const std::uint32_t n_c = geometry.total_positions();
  if (targets.size() != n_c) {
    return Result<CanonicalBinaryMerkleTreeV22>::failure(
        PortErrc::invalid_argument, "placement targets count != N_c");
  }
  std::vector<Digest256> leaves(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const auto& t = targets[f];
    const auto flat = geometry.flat_index(t.axis_coordinates);
    if (!flat || flat.value() != f || t.flat_index != f || t.node_id == 0ULL ||
        t.key_epoch == 0ULL || format::detail::all_zero(t.device_uuid) ||
        format::detail::all_zero(t.device_incarnation) ||
        format::detail::all_zero(t.domain_path_digest)) {
      return Result<CanonicalBinaryMerkleTreeV22>::failure(
          PortErrc::invalid_argument,
          "invalid or out-of-order placement target for Merkle tree");
    }
    leaves[f] = format::w6::compute_hfpx_placement_leaf(
        f, t.node_id, t.device_uuid, t.device_incarnation, t.key_epoch,
        t.domain_path_digest);
  }
  return from_leaves(MerkleTreeDomainKind::placement_merkle, leaves);
}

Result<CanonicalBinaryMerkleTreeV22>
CanonicalBinaryMerkleTreeV22::from_encoded_receipt_frames(
    std::uint32_t expected_total_positions,
    std::span<const Bytes> ordered_hfwr_frames) {
  if (ordered_hfwr_frames.size() != expected_total_positions) {
    return Result<CanonicalBinaryMerkleTreeV22>::failure(
        PortErrc::insufficient_shards,
        "receipt Merkle tree requires exact N_c ordered HFWR v2.2 frames");
  }
  std::vector<Digest256> leaves(expected_total_positions);
  for (std::uint32_t f = 0U; f != expected_total_positions; ++f) {
    if (ordered_hfwr_frames[f].size() != format::w6::kHfwrV22FrameSize) {
      return Result<CanonicalBinaryMerkleTreeV22>::failure(
          PortErrc::invalid_argument, "HFWR v2.2 frame size != 276 B");
    }
    leaves[f] = compute_hfwr_receipt_leaf_digest(ordered_hfwr_frames[f]);
  }
  return from_leaves(MerkleTreeDomainKind::receipt_merkle, leaves);
}

Result<MerkleInclusionProofV22>
CanonicalBinaryMerkleTreeV22::build_inclusion_proof(
    std::uint32_t leaf_index) const {
  if (levels_.empty() || leaf_index >= levels_[0].size()) {
    return Result<MerkleInclusionProofV22>::failure(
        PortErrc::invalid_argument, "leaf_index out of Merkle tree range");
  }
  MerkleInclusionProofV22 proof{};
  proof.domain = domain_;
  proof.leaf_index = leaf_index;
  proof.total_leaves = static_cast<std::uint32_t>(levels_[0].size());
  proof.leaf_digest = levels_[0][leaf_index];
  proof.sibling_digests.reserve(levels_.size() - 1U);

  std::uint32_t idx = leaf_index;
  for (std::size_t lvl = 0U; lvl + 1U < levels_.size(); ++lvl) {
    proof.sibling_digests.push_back(levels_[lvl][idx ^ 1U]);
    idx >>= 1U;
  }
  return Result<MerkleInclusionProofV22>::success(std::move(proof));
}

bool CanonicalBinaryMerkleTreeV22::verify_inclusion_proof(
    const MerkleInclusionProofV22& proof,
    const Digest256& expected_root) noexcept {
  const auto raw_dom = static_cast<std::uint8_t>(proof.domain);
  if (raw_dom < 1U || raw_dom > 3U || proof.total_leaves < 2U ||
      proof.total_leaves > geometry::kMaxSingleCellProductNodes ||
      !geometry::is_power_of_two_u64(proof.total_leaves) ||
      proof.leaf_index >= proof.total_leaves) {
    return false;
  }
  const auto exp_height = geometry::exact_log2_u64(proof.total_leaves);
  if (!exp_height || proof.sibling_digests.size() != *exp_height) {
    return false;
  }

  Digest256 cur = proof.leaf_digest;
  std::uint32_t idx = proof.leaf_index;
  for (std::size_t step = 0U; step != proof.sibling_digests.size(); ++step) {
    const auto level = static_cast<std::uint16_t>(step + 1U);
    const std::uint32_t parent_idx = idx >> 1U;
    const Digest256& sib = proof.sibling_digests[step];
    if ((idx & 1U) == 0U) {
      cur = combine_merkle_parent_for_domain(proof.domain, level, parent_idx,
                                             cur, sib);
    } else {
      cur = combine_merkle_parent_for_domain(proof.domain, level, parent_idx,
                                             sib, cur);
    }
    idx = parent_idx;
  }
  return cur == expected_root;
}

}  // namespace harnessfs::raid::layout
