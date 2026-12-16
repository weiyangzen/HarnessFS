#pragma once

#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/platform/ports/w6/ports_w6.hpp>
#include <harnessfs/store/target/storage_target.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::store::w6 {

enum class StagedClosureObjectKind : std::uint8_t {
  blob_v2 = 1,
  hfdt_tree_v21 = 2,
  hfcm_commit_v21 = 3,
  hfev_event_v21 = 4,
};

struct StagedClosureObjectV22 {
  StagedClosureObjectKind kind{StagedClosureObjectKind::blob_v2};
  format::Digest256 content_id{};
  format::Bytes payload{};
  friend bool operator==(const StagedClosureObjectV22&, const StagedClosureObjectV22&) = default;
};

struct SealedClosureReceiptV22 {
  format::Digest256 staged_closure_root{};
  std::uint32_t object_count{};
  std::uint64_t total_bytes{};
  friend bool operator==(const SealedClosureReceiptV22&, const SealedClosureReceiptV22&) = default;
};

struct HfpxMerkleProofStepV22 {
  std::uint16_t level{};
  std::uint32_t parent_index{};
  bool current_is_right{false};
  format::Digest256 sibling{};
  friend bool operator==(const HfpxMerkleProofStepV22&, const HfpxMerkleProofStepV22&) = default;
};

struct HfpxShardMerkleProofV22 {
  std::uint32_t flat_index{};
  format::Digest256 shard_leaf{};
  std::vector<HfpxMerkleProofStepV22> steps{};
  friend bool operator==(const HfpxShardMerkleProofV22&, const HfpxShardMerkleProofV22&) = default;
};

struct ResolvedPackedExtentV22 {
  format::w6::HfpcExtentEntryV22 entry{};
  format::Bytes payload{};
  format::Digest256 layout_digest{};
  friend bool operator==(const ResolvedPackedExtentV22&, const ResolvedPackedExtentV22&) = default;
};

struct HedgedProductReadPlanV22 {
  format::Digest256 object_or_container_id{};
  std::uint64_t object_generation{};
  std::uint64_t stripe_index{};
  std::vector<std::uint32_t> arrival_order{};
  bool requested_systematic_only{false};
  bool enable_residual_rank_solver{true};
};

struct HedgedProductReadReportV22 {
  format::Bytes logical_payload{};
  format::Digest256 geometry_id{};
  format::Digest256 layout_digest{};
  std::uint32_t shards_probed{};
  std::uint32_t valid_shards_used{};
  std::uint32_t cancelled_inflight_reads{};
  bool count_reached_d_before_cancel{false};
  std::uint32_t rank_deficient_ge_d_continuations{};
  std::optional<platform::ports::w6::ProductReadCancelReason> cancel_reason{};
  friend bool operator==(const HedgedProductReadReportV22&, const HedgedProductReadReportV22&) = default;
};

struct Wave6ProductStoreConfig {
  target::LocalStorageTargetConfig base_target{};
  std::filesystem::path w6_segment_directory{};
  std::filesystem::path w6_index_directory{};
  std::filesystem::path w6_locator_directory{};
  platform::ports::AuthorityScope authority_scope{};
  std::uint64_t signer_node_id{1};
  std::uint64_t signer_key_epoch{1};
  format::Uuid device_incarnation{};
  std::optional<std::array<format::Byte, 32>> local_receipt_seed{};
  std::optional<platform::ports::Ed25519PublicKey> local_receipt_public_key{};
  std::map<std::pair<std::uint64_t, std::uint64_t>, platform::ports::Ed25519PublicKey>
      trusted_node_receipt_keys{};
  platform::ports::w6::Wave6CapabilityAuthPort* w6_auth{nullptr};
  std::uint64_t supported_features{format::w6::kFullV22Mask};
  std::uint64_t committed_features{format::w6::kFullV22Mask};
  std::size_t max_receipt_page_bytes{65536};
};

[[nodiscard]] platform::ports::Result< std::array<std::uint16_t, format::w6::kMaxProductDimensions>>
inverse_product_flat_coordinates(std::uint32_t flat_index,
                                 const format::w6::ProductRaidGeometryV22& geometry) noexcept;

[[nodiscard]] platform::ports::Result<format::Digest256> compute_hfpx_shard_merkle_root(
    std::span<const format::Digest256> shard_leaves);

[[nodiscard]] platform::ports::Result<HfpxShardMerkleProofV22> build_hfpx_shard_merkle_proof(
    std::span<const format::Digest256> shard_leaves, std::uint32_t flat_index);

[[nodiscard]] bool verify_hfpx_shard_merkle_proof(const HfpxShardMerkleProofV22& proof,
                                                  const format::Digest256& expected_merkle_root) noexcept;

[[nodiscard]] platform::ports::Result<format::Digest256> compute_hfwr_receipt_set_merkle_root(
    const format::Digest256& layout_digest, std::uint32_t expected_total_positions,
    std::span<const format::w6::ProductWriteReceiptV22> receipts);

[[nodiscard]] platform::ports::Result<format::Digest256> compute_staged_closure_root_v22(
    std::span<const format::Digest256> sorted_or_unsorted_object_ids);

class Wave6ProductLayoutStore final : public platform::ports::w6::ProductLayoutStorePort {
 public:
  [[nodiscard]] static platform::ports::Result<std::unique_ptr<Wave6ProductLayoutStore>> open(
      Wave6ProductStoreConfig config);

  ~Wave6ProductLayoutStore() override;
  Wave6ProductLayoutStore(const Wave6ProductLayoutStore&) = delete;
  Wave6ProductLayoutStore& operator=(const Wave6ProductLayoutStore&) = delete;

  // Legacy v2.0 StorageTargetPort delegation (zero HFSP 124 B / HFSR 224 B mutation)
  [[nodiscard]] platform::ports::Status stage_shard(
      const platform::ports::StageShardRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::SealedShardInfo> seal_shard(
      const platform::ports::StageShardRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::ReadShardResult> read_shard(
      const platform::ports::ReadShardRequest& request) const override;
  [[nodiscard]] platform::ports::Status verify_receipt(
      const format::DurableReceiptV2& receipt) const override;
  [[nodiscard]] platform::ports::Status publish_locator(
      const platform::ports::LocatorRecord& record) override;
  [[nodiscard]] platform::ports::Result<platform::ports::LocatorRecord> lookup_locator(
      const platform::ports::StorageObjectKey& key) const override;
  [[nodiscard]] platform::ports::Status erase(
      const platform::ports::EraseProofRequest& request) override;
  [[nodiscard]] platform::ports::Status forget_segment(std::uint64_t segment_id) override;

  // Wave-6 ProductLayoutStorePort contract
  [[nodiscard]] platform::ports::Status stage_product_shard(
      const platform::ports::w6::ProductShardAddressV22& address,
      const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const format::Byte> shard_payload) override;
  [[nodiscard]] platform::ports::Result<format::w6::ProductWriteReceiptV22> seal_product_shard(
      const platform::ports::w6::ProductShardAddressV22& address,
      const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const format::Byte> shard_payload) override;
  [[nodiscard]] platform::ports::Result<format::Bytes> read_product_shard(
      const platform::ports::w6::ProductShardAddressV22& address) const override;
  [[nodiscard]] platform::ports::Status persist_packed_container(
      const format::w6::PackedContainerV22& container) override;
  [[nodiscard]] platform::ports::Result<format::w6::PackedContainerV22> read_packed_container(
      const format::Digest256& container_id) const override;
  [[nodiscard]] platform::ports::Status publish_product_locator_root(
      const platform::ports::w6::ProductLocatorCommitRootV22& commit_root,
      std::span<const format::w6::ProductWriteReceiptV22> full_receipts) override;
  [[nodiscard]] platform::ports::Result<platform::ports::w6::ProductLocatorCommitRootV22>
  lookup_product_locator_root(const format::Digest256& object_or_container_id,
                              std::uint64_t object_generation,
                              std::uint64_t stripe_index) const override;
  [[nodiscard]] platform::ports::Status erase_physical_layout(
      const platform::ports::w6::PhysicalLayoutEraseRequestV22& request) override;

  // Wave-6 geometry registry, immutable staged closures, paged receipts & hedged product reads
  [[nodiscard]] platform::ports::Result<format::Digest256> register_product_geometry(
      const format::w6::ProductRaidGeometryV22& geometry);
  [[nodiscard]] platform::ports::Result<format::w6::ProductRaidGeometryV22> lookup_product_geometry(
      const format::Digest256& geometry_id) const;

  [[nodiscard]] platform::ports::Status stage_immutable_closure_object(
      const StagedClosureObjectV22& object);
  [[nodiscard]] platform::ports::Result<SealedClosureReceiptV22> seal_immutable_closure(
      std::span<const format::Digest256> root_object_ids);
  [[nodiscard]] platform::ports::Result<StagedClosureObjectV22> read_sealed_closure_object(
      const format::Digest256& content_id) const;

  [[nodiscard]] platform::ports::Result<std::vector<format::w6::ProductWriteReceiptV22>>
  load_paged_receipts(const format::Digest256& layout_digest) const;
  [[nodiscard]] std::size_t receipt_page_count(const format::Digest256& layout_digest) const;

  [[nodiscard]] platform::ports::Status release_packed_extent_reference(
      const format::Digest256& container_id, const format::Digest256& object_id,
      std::uint64_t object_generation, std::uint64_t logical_offset);
  [[nodiscard]] std::size_t live_packed_extent_references(
      const format::Digest256& container_id) const;

  [[nodiscard]] platform::ports::Result<HedgedProductReadReportV22> read_product_stripe_hedged(
      const HedgedProductReadPlanV22& plan,
      const platform::ports::w6::ProductErasureCodecPort& codec,
      const std::function<platform::ports::Result<format::Bytes>(
          const platform::ports::w6::ProductShardAddressV22&)>& shard_fetcher = {}) const;

  [[nodiscard]] platform::ports::Result<ResolvedPackedExtentV22> resolve_packed_extent(
      const format::Digest256& container_id, std::uint64_t container_generation,
      std::uint64_t stripe_index, const format::Digest256& object_id,
      std::uint64_t object_generation, std::uint64_t logical_offset,
      const platform::ports::w6::ProductErasureCodecPort& codec) const;

  [[nodiscard]] platform::ports::Result<format::Bytes> read_mixed_geometry_object(
      const format::Digest256& object_id, std::uint64_t object_generation,
      std::uint64_t stripe_count, const platform::ports::w6::ProductErasureCodecPort& codec) const;

  void set_voter_configs(format::ResolvedVoterConfig old_cfg,
                         std::optional<format::ResolvedVoterConfig> new_cfg = std::nullopt);
  void set_authority_epoch(std::uint64_t authority_epoch);

 private:
  struct Impl;
  explicit Wave6ProductLayoutStore(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] inline platform::ports::Result<std::unique_ptr<platform::ports::w6::ProductLayoutStorePort>>
open_product_layout_store(Wave6ProductStoreConfig config) {
  auto opened = Wave6ProductLayoutStore::open(std::move(config));
  if (!opened) {
    return platform::ports::Result<
        std::unique_ptr<platform::ports::w6::ProductLayoutStorePort>>::failure(opened.error());
  }
  return platform::ports::Result<
      std::unique_ptr<platform::ports::w6::ProductLayoutStorePort>>::success(
      std::move(opened).value());
}

}  // namespace harnessfs::store::w6
