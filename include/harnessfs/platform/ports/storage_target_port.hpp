#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <cstdint>
#include <span>
#include <vector>

namespace harnessfs::platform::ports {

struct StorageObjectKey {
  Digest256 content_id{};
  std::uint64_t generation{};
  std::uint64_t extent_index{};
  std::uint8_t shard_index{};

  friend bool operator==(const StorageObjectKey&,
                         const StorageObjectKey&) = default;
};

struct StorageShardTarget {
  Uuid node_uuid{};
  Uuid device_uuid{};

  friend bool operator==(const StorageShardTarget&,
                         const StorageShardTarget&) = default;
};

struct StageShardRequest {
  Uuid cluster_uuid{};
  StorageObjectKey key{};
  StorageShardTarget target{};
  format::PersistentHeaderV2 header{};
  std::span<const Byte> payload{};
  std::uint64_t layout_epoch{};
};

struct SealedShardInfo {
  StorageShardTarget location{};
  std::uint64_t segment_id{};
  format::DurableReceiptV2 receipt_v2{};

  friend bool operator==(const SealedShardInfo&,
                         const SealedShardInfo&) = default;
};

struct ReadShardRequest {
  StorageObjectKey key{};
  std::uint64_t expected_layout_epoch{};
  bool verify_checksum{true};

  friend bool operator==(const ReadShardRequest&,
                         const ReadShardRequest&) = default;
};

struct ReadShardResult {
  format::PersistentHeaderV2 header{};
  Bytes payload{};

  friend bool operator==(const ReadShardResult&,
                         const ReadShardResult&) = default;
};

struct LocatorRecord {
  StorageObjectKey key{};
  std::uint64_t layout_epoch{};
  std::vector<SealedShardInfo> sealed_shards{};

  friend bool operator==(const LocatorRecord&, const LocatorRecord&) = default;
};

struct EraseProofRequest {
  StorageObjectKey key{};
  format::GcProofV2 gc_proof{};
  format::QuorumCertV21 quorum_cert{};

  friend bool operator==(const EraseProofRequest&,
                         const EraseProofRequest&) = default;
};

class StorageTargetPort {
 public:
  virtual ~StorageTargetPort() = default;

  [[nodiscard]] virtual Status stage_shard(const StageShardRequest& request) = 0;
  [[nodiscard]] virtual Result<SealedShardInfo> seal_shard(
      const StageShardRequest& request) = 0;
  [[nodiscard]] virtual Result<ReadShardResult> read_shard(
      const ReadShardRequest& request) const = 0;
  [[nodiscard]] virtual Status verify_receipt(
      const format::DurableReceiptV2& receipt) const = 0;
  [[nodiscard]] virtual Status publish_locator(
      const LocatorRecord& record) = 0;
  [[nodiscard]] virtual Result<LocatorRecord> lookup_locator(
      const StorageObjectKey& key) const = 0;
  [[nodiscard]] virtual Status erase(const EraseProofRequest& request) = 0;
  [[nodiscard]] virtual Status forget_segment(std::uint64_t segment_id) = 0;
};

}  // namespace harnessfs::platform::ports
