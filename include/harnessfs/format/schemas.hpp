#pragma once

#include "codec.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace harnessfs::format {

using Uuid = std::array<Byte, 16>;
using Digest256 = std::array<Byte, 32>;
using Signature512 = std::array<Byte, 64>;

inline constexpr SchemaVersion kPersistentVersion{1, 0};
inline constexpr SchemaVersion kWireVersion{1, 1};
inline constexpr SchemaVersion kReceiptVersion{1, 0};
inline constexpr SchemaVersion kPlacementMapVersion{1, 0};
inline constexpr SchemaVersion kRaftCommandVersion{1, 0};

inline constexpr std::uint32_t kMaximumLogicalRecord = 4U * 1024U * 1024U;
inline constexpr std::uint32_t kMaximumWireBody = 1024U * 1024U;
inline constexpr std::uint32_t kMaximumRaftCommandBody = 1024U * 1024U;
inline constexpr std::uint16_t kMaximumPlacementEntries = 1024;

enum class Codec : std::uint8_t {
  rep2 = 1,
  rep3 = 2,
  xor_p = 3,
  reed_solomon_pq = 4,
};

struct PersistentHeader {
  SchemaVersion version{kPersistentVersion};
  Uuid cluster_uuid{};
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};
  std::uint64_t layout_epoch{};
  std::uint8_t k{};
  std::uint8_t m{};
  std::uint8_t shard_index{};
  Codec codec{};
  std::uint32_t logical_length{};
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};

  friend bool operator==(const PersistentHeader&,
                         const PersistentHeader&) = default;
};

enum class WireMessageType : std::uint16_t {
  hello = 1,
  request = 2,
  response = 3,
  storage_write = 4,
  storage_read = 5,
  control = 6,
};

struct WireEnvelope {
  SchemaVersion version{kWireVersion};
  Uuid cluster_uuid{};
  Uuid peer_uuid{};
  Uuid request_uuid{};
  std::uint64_t sequence{};
  WireMessageType message_type{};
  std::uint16_t flags{};
  std::uint64_t required_features{};
  std::uint64_t optional_features{};
  Bytes body;

  friend bool operator==(const WireEnvelope&, const WireEnvelope&) = default;
};

struct DurableReceipt {
  SchemaVersion version{kReceiptVersion};
  Uuid cluster_uuid{};
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};
  std::uint64_t layout_epoch{};
  Uuid storage_node_uuid{};
  Uuid device_uuid{};
  std::uint8_t shard_index{};
  std::uint8_t k{};
  std::uint8_t m{};
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};
  std::uint64_t seal_sequence{};

  friend bool operator==(const DurableReceipt&, const DurableReceipt&) =
      default;
};

enum class PlacementState : std::uint8_t {
  eligible = 1,
  draining = 2,
  unavailable = 3,
};

struct PlacementEntry {
  Uuid node_uuid{};
  Uuid device_uuid{};
  Uuid failure_domain_uuid{};
  std::uint64_t capacity_bytes{};
  std::uint64_t available_bytes{};
  std::uint32_t weight{};
  PlacementState state{};

  friend bool operator==(const PlacementEntry&, const PlacementEntry&) =
      default;
};

struct PlacementMap {
  SchemaVersion version{kPlacementMapVersion};
  Uuid cluster_uuid{};
  std::uint64_t placement_epoch{};
  std::uint64_t committed_raft_index{};
  std::uint64_t required_format_features{};
  Uuid signer_uuid{};
  std::vector<PlacementEntry> entries;
  Signature512 signature{};

  friend bool operator==(const PlacementMap&, const PlacementMap&) = default;
};

enum class RaftCommandKind : std::uint16_t {
  create = 1,
  rename = 2,
  link = 3,
  unlink = 4,
  publish_manifest = 5,
  acknowledge_result_floor = 6,
  expire_session = 7,
  update_cluster = 8,
  commit_format_feature = 9,
};

struct RaftCommand {
  SchemaVersion version{kRaftCommandVersion};
  Uuid cluster_uuid{};
  Uuid client_uuid{};
  std::uint64_t session_epoch{};
  std::uint64_t request_sequence{};
  RaftCommandKind kind{};
  std::uint64_t required_features{};
  Bytes body;

  friend bool operator==(const RaftCommand&, const RaftCommand&) = default;
};

}  // namespace harnessfs::format
