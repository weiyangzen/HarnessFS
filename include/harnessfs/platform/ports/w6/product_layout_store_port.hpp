#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/hfgp_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace harnessfs::platform::ports::w6 {

struct ProductShardAddressV22 {
  CellUuid cell_uuid{};
  Digest256 layout_digest{};
  std::uint32_t flat_index{};
  std::uint64_t placement_epoch{}, allocation_gen{};
  friend bool operator==(const ProductShardAddressV22&, const ProductShardAddressV22&) = default;
};

struct ProductLocatorCommitRootV22 {
  format::w6::ProductStripeLayoutV22 layout{};
  Digest256 layout_digest{}, receipt_merkle_root{};
  std::uint32_t distinct_receipt_count{};
  friend bool operator==(const ProductLocatorCommitRootV22&, const ProductLocatorCommitRootV22&) = default;
};

struct PhysicalLayoutEraseRequestV22 {
  ProductShardAddressV22 address{};
  format::w6::GcProofV21 gc_proof_v21{};
  friend bool operator==(const PhysicalLayoutEraseRequestV22&, const PhysicalLayoutEraseRequestV22&) = default;
};

struct TxnIdempotencyRecordV22 {
  bool exists{false};
  Digest256 stored_request_digest{};
  Bytes committed_result_bytes{};
  friend bool operator==(const TxnIdempotencyRecordV22&, const TxnIdempotencyRecordV22&) = default;
};

class ProductLayoutStorePort : public StorageTargetPort {
 public:
  ~ProductLayoutStorePort() override = default;
  [[nodiscard]] virtual Status stage_product_shard(
      const ProductShardAddressV22& address, const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const Byte> shard_payload) = 0;
  [[nodiscard]] virtual Result<format::w6::ProductWriteReceiptV22> seal_product_shard(
      const ProductShardAddressV22& address, const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const Byte> shard_payload) = 0;
  [[nodiscard]] virtual Result<Bytes> read_product_shard(const ProductShardAddressV22& address) const = 0;
  [[nodiscard]] virtual Status persist_packed_container(const format::w6::PackedContainerV22& container) = 0;
  [[nodiscard]] virtual Result<format::w6::PackedContainerV22> read_packed_container(const Digest256& container_id) const = 0;
  [[nodiscard]] virtual Status publish_product_locator_root(
      const ProductLocatorCommitRootV22& commit_root,
      std::span<const format::w6::ProductWriteReceiptV22> full_receipts) = 0;
  [[nodiscard]] virtual Result<ProductLocatorCommitRootV22> lookup_product_locator_root(
      const Digest256& object_or_container_id, std::uint64_t object_generation, std::uint64_t stripe_index) const = 0;
  [[nodiscard]] virtual Status erase_physical_layout(const PhysicalLayoutEraseRequestV22& request) = 0;
};

class Wave6MetadataStateMachinePort : public MetadataStateMachinePort {
 public:
  ~Wave6MetadataStateMachinePort() override = default;
  [[nodiscard]] virtual Result<TxnIdempotencyRecordV22> lookup_txn_idempotency_step0(
      const format::w6::TxnIdempotencyKeyV22& key) const = 0;
  [[nodiscard]] virtual Result<MetadataApplyResult> apply_certified_root_txn(
      const AuthorityScope& scope, RaftLogIndex raft_index, RaftTerm term,
      const format::w6::CertifiedRootTxnEntryV22& entry) = 0;
  [[nodiscard]] virtual Status register_product_geometry(
      const AuthorityScope& scope, const format::w6::ProductRaidGeometryV22& geometry) = 0;
  [[nodiscard]] virtual Status register_product_locator_root(
      const AuthorityScope& scope, const ProductLocatorCommitRootV22& commit_root) = 0;
  [[nodiscard]] virtual Result<Digest256> advance_transition_plan_cas(
      const AuthorityScope& scope, const std::optional<Digest256>& expected_previous_plan_digest,
      const format::w6::ProductTransitionPlanV22& next_plan) = 0;
  [[nodiscard]] virtual Status record_typed_dirty_root(
      std::uint16_t slot_index_0_to_5, const Digest256& root_digest, std::uint64_t raft_seq) = 0;
  [[nodiscard]] virtual Result<std::uint64_t> resolve_hfdt_occurrence_rank(
      const Digest256& root_tree_id, std::string_view relative_path) const = 0;
};

}  // namespace harnessfs::platform::ports::w6
