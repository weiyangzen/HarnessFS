#pragma once

#include <harnessfs/format/w6/hfgp_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/w6/product_layout_store_port.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>
#include <harnessfs/raid/layout/merkle_trees.hpp>
#include <harnessfs/raid/layout/packed_container.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <tuple>
#include <vector>

namespace harnessfs::raid::layout {

// Raft command 0x0301 (product_locator_publish) root-only cap: <= 1 KiB
// (V22-GRILL-R2-13 & V22-GRILL-R2-35).
inline constexpr std::size_t kMaxRaftRootOnlyPublishBytes = 1024U;
inline constexpr std::array<Byte, 4> kHflpPublishCmdMagic{'H', 'F', 'L', 'P'};
inline constexpr std::size_t kHflpPublishCmdPayloadSize =
    format::w6::kHfpxV22PayloadSize + 32U + 32U + 4U;  // 436 B (452 B framed)

struct LiveStripeFreshnessContext {
  format::Uuid cluster_uuid{};
  format::Digest256 authority_scope_id{};
  format::Uuid cell_uuid{};
  std::uint64_t live_authority_epoch{0ULL};
  std::uint64_t live_allocation_gen{0ULL};
  std::uint64_t live_placement_epoch{0ULL};
  format::Digest256 expected_membership_root{};
  std::uint64_t supported_features{format::w6::kFullV22Mask};
  std::uint64_t committed_features{format::w6::kFullV22Mask};
};

// Enforces 5-way key-role isolation (`KeyRole::node_receipt` exclusively),
// node/key_epoch binding, and revocation checks for HFWR v2.2 receipt signers.
class NodeReceiptSignerRegistry final {
 public:
  [[nodiscard]] platform::ports::Status register_signer_key(
      std::uint64_t node_id, std::uint64_t key_epoch,
      platform::ports::KeyRole role,
      const platform::ports::AuthorityScope& scope,
      const platform::ports::Ed25519PublicKey& public_key,
      const format::Digest256& key_id);

  [[nodiscard]] platform::ports::Status revoke_key(
      const format::Digest256& key_id);

  [[nodiscard]] platform::ports::Result<platform::ports::Ed25519PublicKey>
  resolve_active_receipt_signer(
      std::uint64_t node_id, std::uint64_t key_epoch,
      const format::Uuid& expected_cluster_uuid,
      const format::Uuid& expected_cell_uuid) const;

 private:
  mutable std::mutex mu_{};
  platform::ports::KeyRoleRegistry role_registry_{};
  std::map<std::pair<std::uint64_t, std::uint64_t>,
           platform::ports::ScopedKeyDescriptor>
      by_node_epoch_{};
};

struct ReceiptCandidateWithProofsV22 {
  format::Bytes framed_hfwr{};
  MerkleInclusionProofV22 shard_merkle_proof{};
  MerkleInclusionProofV22 placement_merkle_proof{};
  platform::ports::w6::ProductShardPlacementTargetV22 expected_target{};
};

struct CompleteStripePublicationBundleV22 {
  platform::ports::w6::ProductLocatorCommitRootV22 commit_root{};
  format::Bytes raft_root_only_command_frame{};  // 452 B <= 1 KiB
  std::vector<format::w6::ProductWriteReceiptV22> ordered_receipts{};
  std::vector<format::Bytes> ordered_receipt_frames{};
};

// Constructs and validates an immutable HFPX v2.2 (368 B payload / 384 B framed)
// layout record binding geometry_id, shard_merkle_root, placement_root,
// membership_root, authority_epoch, allocation_gen, and optional HFPC root.
[[nodiscard]] platform::ports::Result<format::w6::ProductStripeLayoutV22>
build_validated_hfpx_layout_v22(
    const geometry::ProductGeometryDescriptor& geometry,
    const LiveStripeFreshnessContext& freshness,
    format::w6::HfpxContainerKind container_kind,
    const format::Digest256& object_or_container_id,
    std::uint64_t object_generation, std::uint64_t stripe_index,
    std::uint64_t logical_offset, std::uint64_t logical_bytes,
    std::uint64_t layout_epoch,
    const format::Digest256& logical_content_digest,
    const format::Digest256& packed_index_root,
    const format::Digest256& shard_merkle_root,
    const format::Digest256& placement_root);

// Strictly decodes and verifies a single framed HFWR v2.2 (260 B payload /
// 276 B framed; rejecting legacy v2.1 264 B fail-closed!) against live HFPX
// freshness, axis_coordinates <-> flat_index bijection, certified placement &
// device_incarnation, non-revoked KeyRole::node_receipt Ed25519 signature, and
// BOTH shard & placement BLAKE3 Merkle inclusion proofs.
[[nodiscard]] platform::ports::Result<format::w6::ProductWriteReceiptV22>
verify_framed_hfwr_receipt_v22(
    const geometry::ProductGeometryDescriptor& geometry,
    const format::w6::ProductStripeLayoutV22& live_layout,
    const LiveStripeFreshnessContext& freshness,
    const NodeReceiptSignerRegistry& signer_registry,
    const ReceiptCandidateWithProofsV22& candidate);

// Enforces the Complete-Receipt Publication Law (V22-GRILL-R2-13):
//   - Requires ALL N_c distinct coordinates 0..N_c-1 verified before publish
//   - Rejects < N_c receipts (zero degraded publication!)
//   - Rejects duplicate-coordinate / duplicate-flat_index inflation
//   - Emits bounded <= 1 KiB Raft root-only commit record + ordered full receipts
[[nodiscard]] platform::ports::Result<CompleteStripePublicationBundleV22>
verify_and_bundle_complete_stripe_receipts_v22(
    const geometry::ProductGeometryDescriptor& geometry,
    const format::w6::ProductStripeLayoutV22& live_layout,
    const LiveStripeFreshnessContext& freshness,
    const NodeReceiptSignerRegistry& signer_registry,
    std::span<const ReceiptCandidateWithProofsV22> candidates);

// Encodes / decodes the bounded <= 1 KiB (452 B framed) Raft 0x0301
// root-only publication command binding HFPX + layout_digest + receipt_merkle_root.
[[nodiscard]] platform::ports::Result<format::Bytes>
encode_raft_locator_publish_command_v22(
    const platform::ports::w6::ProductLocatorCommitRootV22& root,
    std::uint64_t supported_mask = format::w6::kFullV22Mask,
    std::uint64_t committed_mask = format::w6::kFullV22Mask);

[[nodiscard]] platform::ports::Result<
    platform::ports::w6::ProductLocatorCommitRootV22>
decode_raft_locator_publish_command_v22(
    std::span<const Byte> framed_cmd,
    std::uint64_t supported_mask = format::w6::kFullV22Mask,
    std::uint64_t committed_mask = format::w6::kFullV22Mask);

// Paged durable ProductLayoutStorePort implementation (PLT-013) supporting
// immutable shard staging/sealing, HFPC persistence, complete-N_c root-only
// locator publication (persisting full HFWR receipts out-of-band), and
// zero-trust HFGP v2.1 purpose_tag=6 physical-layout retirement.
class PagedProductLayoutStoreV22 final
    : public platform::ports::w6::ProductLayoutStorePort {
 public:
  struct NodeSealCredential {
    std::uint64_t node_id{0ULL};
    std::uint64_t key_epoch{0ULL};
    format::Uuid device_incarnation{};
    std::array<Byte, 32> ed25519_seed{};
  };

  PagedProductLayoutStoreV22(
      format::Uuid cluster_uuid, format::Digest256 authority_scope_id,
      std::optional<format::ResolvedVoterConfig> voter_config = std::nullopt);

  void configure_node_seal_credential(std::uint32_t flat_index,
                                      const NodeSealCredential& cred);
  void set_voter_config(format::ResolvedVoterConfig cfg);

  // --- Wave-6 ProductLayoutStorePort ---
  [[nodiscard]] platform::ports::Status stage_product_shard(
      const platform::ports::w6::ProductShardAddressV22& address,
      const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const Byte> shard_payload) override;

  [[nodiscard]] platform::ports::Result<format::w6::ProductWriteReceiptV22>
  seal_product_shard(const platform::ports::w6::ProductShardAddressV22& address,
                     const format::w6::ProductRaidGeometryV22& geometry,
                     std::span<const Byte> shard_payload) override;

  [[nodiscard]] platform::ports::Result<Bytes> read_product_shard(
      const platform::ports::w6::ProductShardAddressV22& address) const override;

  [[nodiscard]] platform::ports::Status persist_packed_container(
      const format::w6::PackedContainerV22& container) override;

  [[nodiscard]] platform::ports::Result<format::w6::PackedContainerV22>
  read_packed_container(const format::Digest256& container_id) const override;

  [[nodiscard]] platform::ports::Status publish_product_locator_root(
      const platform::ports::w6::ProductLocatorCommitRootV22& commit_root,
      std::span<const format::w6::ProductWriteReceiptV22> full_receipts) override;

  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::ProductLocatorCommitRootV22>
  lookup_product_locator_root(const format::Digest256& object_or_container_id,
                              std::uint64_t object_generation,
                              std::uint64_t stripe_index) const override;

  [[nodiscard]] platform::ports::Result<
      std::vector<format::w6::ProductWriteReceiptV22>>
  read_paged_receipts(const format::Digest256& layout_digest) const;

  [[nodiscard]] platform::ports::Status erase_physical_layout(
      const platform::ports::w6::PhysicalLayoutEraseRequestV22& request) override;

  // --- Base StorageTargetPort (PLT-011) ---
  [[nodiscard]] platform::ports::Status stage_shard(
      const platform::ports::StageShardRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::SealedShardInfo>
  seal_shard(const platform::ports::StageShardRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::ReadShardResult>
  read_shard(const platform::ports::ReadShardRequest& request) const override;
  [[nodiscard]] platform::ports::Status verify_receipt(
      const format::DurableReceiptV2& receipt) const override;
  [[nodiscard]] platform::ports::Status publish_locator(
      const platform::ports::LocatorRecord& record) override;
  [[nodiscard]] platform::ports::Result<platform::ports::LocatorRecord>
  lookup_locator(const platform::ports::StorageObjectKey& key) const override;
  [[nodiscard]] platform::ports::Status erase(
      const platform::ports::EraseProofRequest& request) override;
  [[nodiscard]] platform::ports::Status forget_segment(
      std::uint64_t segment_id) override;

 private:
  using ShardKey = std::tuple<format::Uuid, format::Digest256, std::uint32_t,
                              std::uint64_t, std::uint64_t>;
  using LocatorKey =
      std::tuple<format::Digest256, std::uint64_t, std::uint64_t>;

  struct StagedOrSealedShard {
    Bytes payload{};
    bool sealed{false};
  };

  mutable std::mutex mu_{};
  format::Uuid cluster_uuid_{};
  format::Digest256 authority_scope_id_{};
  std::optional<format::ResolvedVoterConfig> voter_config_{};
  std::map<std::uint32_t, NodeSealCredential> creds_by_flat_{};
  std::map<ShardKey, StagedOrSealedShard> shards_{};
  std::map<format::Digest256, format::w6::PackedContainerV22> containers_{};
  std::map<LocatorKey, platform::ports::w6::ProductLocatorCommitRootV22>
      published_roots_{};
  std::map<format::Digest256, std::vector<format::w6::ProductWriteReceiptV22>>
      paged_receipts_{};
};

}  // namespace harnessfs::raid::layout
