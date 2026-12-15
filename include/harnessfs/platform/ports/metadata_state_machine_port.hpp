#pragma once

#include <harnessfs/platform/ports/port_types.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>

#include <cstdint>
#include <string_view>
#include <vector>

namespace harnessfs::platform::ports {

struct ManifestBlockLookup {
  Digest256 block_id{};
  std::uint64_t generation{};
  format::ManifestBlockV2 block{};

  friend bool operator==(const ManifestBlockLookup&,
                         const ManifestBlockLookup&) = default;
};

struct LiveObjectRef {
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t logical_bytes{};

  friend bool operator==(const LiveObjectRef&, const LiveObjectRef&) = default;
};

struct InodeMetadataView {
  InodeId ino{};
  std::uint64_t inode_gen{};
  std::uint64_t data_gen{};
  std::uint64_t size_bytes{};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  Digest256 manifest_root{};

  friend bool operator==(const InodeMetadataView&,
                         const InodeMetadataView&) = default;
};

struct DirtyRootEntry {
  InodeId ino{};
  Digest256 root_id{};
  std::uint64_t dirty_since_seq{};

  friend bool operator==(const DirtyRootEntry&,
                         const DirtyRootEntry&) = default;
};

struct MetadataApplyRequest {
  AuthorityScope scope{};
  RaftLogIndex raft_index{};
  RaftTerm term{};
  format::RaftCommandV2 command{};

  friend bool operator==(const MetadataApplyRequest&,
                         const MetadataApplyRequest&) = default;
};

struct MetadataApplyResult {
  RaftLogIndex applied_index{};
  Digest256 state_digest{};
  Bytes response_payload{};

  friend bool operator==(const MetadataApplyResult&,
                         const MetadataApplyResult&) = default;
};

class ManifestReader {
 public:
  virtual ~ManifestReader() = default;

  [[nodiscard]] virtual Result<Digest256> get_inode_manifest(
      InodeId ino) const = 0;
  [[nodiscard]] virtual Result<ManifestBlockLookup> read_manifest_block(
      const Digest256& block_id, std::uint64_t expected_gen) const = 0;
  [[nodiscard]] virtual Result<std::vector<LiveObjectRef>> list_live_extents(
      InodeId ino) const = 0;
  [[nodiscard]] virtual Result<bool> is_object_referenced(
      const Digest256& object_id, std::uint64_t data_generation) const = 0;
  [[nodiscard]] virtual Result<std::vector<LiveObjectRef>> diff_manifest_roots(
      const Digest256& base_root, const Digest256& target_root) const = 0;
};

using ManifestReaderPort = ManifestReader;

class MetadataStateMachinePort : public ManifestReader {
 public:
  ~MetadataStateMachinePort() override = default;

  [[nodiscard]] virtual Result<MetadataApplyResult> apply_committed(
      const MetadataApplyRequest& request) = 0;
  [[nodiscard]] virtual Result<InodeId> lookup(InodeId parent,
                                               std::string_view name) const = 0;
  [[nodiscard]] virtual Result<InodeMetadataView> getattr(
      InodeId ino) const = 0;
  [[nodiscard]] virtual Status record_dirty_root(
      const DirtyRootEntry& entry) = 0;
  [[nodiscard]] virtual Result<bool> check_tombstone_safe(
      const Digest256& object_id, std::uint64_t data_generation,
      std::uint64_t frozen_seq) const = 0;
  [[nodiscard]] virtual Status register_locator_epoch(
      std::uint64_t layout_epoch) = 0;
};

}  // namespace harnessfs::platform::ports
