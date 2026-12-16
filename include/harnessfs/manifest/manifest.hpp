#pragma once

#include <harnessfs/format/formats.hpp>

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::manifest {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = format::Digest256;
using DurableReceipt = format::DurableReceipt;

inline constexpr std::uint16_t kManifestBlockFormatVersion = 1;
inline constexpr std::uint32_t kDefaultMaximumBlockBytes = 1024U * 1024U;

enum class Protection : std::uint8_t {
  rep2 = 2,
  rep3 = 3,
};

enum class BlockKind : std::uint8_t {
  leaf = 1,
  branch = 2,
};

enum class ManifestErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_argument,
  malformed_block,
  noncanonical,
  resource_limit,
  immutable_conflict,
  unknown_block,
  invalid_receipt,
  unexpected_receipt,
  receipt_mismatch,
  receipt_conflict,
  incomplete_protection,
  unreachable_root,
  malformed_graph,
  generation_conflict,
  no_committed_manifest,
  checksum_mismatch,
  counter_exhausted,
  corrupt_data,
};

[[nodiscard]] constexpr std::string_view to_string(
    ManifestErrc error) noexcept {
  switch (error) {
    case ManifestErrc::none: return "none";
    case ManifestErrc::invalid_config: return "invalid_config";
    case ManifestErrc::invalid_argument: return "invalid_argument";
    case ManifestErrc::malformed_block: return "malformed_block";
    case ManifestErrc::noncanonical: return "noncanonical";
    case ManifestErrc::resource_limit: return "resource_limit";
    case ManifestErrc::immutable_conflict: return "immutable_conflict";
    case ManifestErrc::unknown_block: return "unknown_block";
    case ManifestErrc::invalid_receipt: return "invalid_receipt";
    case ManifestErrc::unexpected_receipt: return "unexpected_receipt";
    case ManifestErrc::receipt_mismatch: return "receipt_mismatch";
    case ManifestErrc::receipt_conflict: return "receipt_conflict";
    case ManifestErrc::incomplete_protection:
      return "incomplete_protection";
    case ManifestErrc::unreachable_root: return "unreachable_root";
    case ManifestErrc::malformed_graph: return "malformed_graph";
    case ManifestErrc::generation_conflict: return "generation_conflict";
    case ManifestErrc::no_committed_manifest:
      return "no_committed_manifest";
    case ManifestErrc::checksum_mismatch: return "checksum_mismatch";
    case ManifestErrc::counter_exhausted: return "counter_exhausted";
    case ManifestErrc::corrupt_data: return "corrupt_data";
  }
  return "unknown";
}

struct BlockRef {
  Digest256 object_id{};
  std::uint64_t generation{};
  std::uint64_t block_index{};
  std::uint64_t logical_begin{};
  std::uint64_t logical_end{};

  friend constexpr bool operator==(const BlockRef&, const BlockRef&) = default;
  friend constexpr auto operator<=>(const BlockRef&, const BlockRef&) = default;
};

struct ManifestError {
  ManifestErrc code{ManifestErrc::none};
  BlockRef block{};
  std::uint64_t expected{};
  std::uint64_t actual{};
  std::vector<std::uint8_t> missing_replicas;

  friend bool operator==(const ManifestError&, const ManifestError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(ManifestErrc code, BlockRef block = {},
                        std::uint64_t expected = 0,
                        std::uint64_t actual = 0,
                        std::vector<std::uint8_t> missing = {}) {
    Result result;
    result.error_ = {code, block, expected, actual, std::move(missing)};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const ManifestError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  ManifestError error_{};
};

struct Status {
  ManifestError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == ManifestErrc::none;
  }
};

// A manifest leaf deliberately contains logical identity only. Physical codec,
// layout, node, device, and shard information belongs to mutable locators and
// can never enter the immutable Merkle payload.
struct LogicalExtent {
  Digest256 content_id{};
  std::uint64_t object_generation{};
  std::uint64_t logical_offset{};
  std::uint64_t logical_length{};
  Digest256 content_root{};

  friend constexpr bool operator==(const LogicalExtent&,
                                   const LogicalExtent&) = default;
};

struct ManifestBlock {
  BlockKind kind{BlockKind::leaf};
  std::uint64_t generation{};
  std::uint64_t block_index{};
  std::uint64_t logical_begin{};
  std::uint64_t logical_end{};
  std::vector<LogicalExtent> extents;
  std::vector<BlockRef> children;

  friend bool operator==(const ManifestBlock&, const ManifestBlock&) = default;
};

struct EncodedBlock {
  BlockRef reference;
  ManifestBlock block;
  Bytes bytes;

  friend bool operator==(const EncodedBlock&, const EncodedBlock&) = default;
};

struct ReplicaTarget {
  Uuid storage_node_uuid{};
  Uuid device_uuid{};

  friend constexpr bool operator==(const ReplicaTarget&,
                                   const ReplicaTarget&) = default;
  friend constexpr auto operator<=>(const ReplicaTarget&,
                                    const ReplicaTarget&) = default;
};

struct ManifestConfig {
  Uuid cluster_uuid{};
  std::uint64_t layout_epoch{};
  // Every eligible manifest device. Multiple devices may belong to one node;
  // the number of distinct nodes selects REP2 (two) or REP3 (three or four).
  std::vector<ReplicaTarget> eligible_targets;
  std::uint32_t maximum_block_bytes{kDefaultMaximumBlockBytes};
  std::size_t maximum_manifest_blocks{65'536};
  std::size_t maximum_tree_depth{64};
};

struct BlockProtection {
  BlockRef reference;
  std::uint32_t payload_length{};
  Protection policy{Protection::rep2};
  std::vector<ReplicaTarget> targets;
  std::vector<std::optional<DurableReceipt>> receipts;

  [[nodiscard]] bool fully_protected() const noexcept;
  [[nodiscard]] std::vector<std::uint8_t> missing_replicas() const;
  friend bool operator==(const BlockProtection&, const BlockProtection&) =
      default;
};

struct InodeManifest {
  std::uint64_t inode{};
  std::uint64_t data_generation{};
  BlockRef root;
  std::uint64_t committed_at_sequence{};

  friend constexpr bool operator==(const InodeManifest&,
                                   const InodeManifest&) = default;
};

struct ManifestView {
  InodeManifest inode;
  std::uint64_t logical_size{};
  std::vector<LogicalExtent> extents;

  friend bool operator==(const ManifestView&, const ManifestView&) = default;
};

// Portable BLAKE3-256 delegated to platform::crypto (no duplicate hash impl).
using harnessfs::platform::crypto::blake3_256;

// Canonical versioned encoding. decode_manifest_block rejects malformed,
// oversized, noncanonical, or checksum-mismatched bytes before returning a
// block. Supplying expected binds a storage read to the Merkle reference.
[[nodiscard]] Result<EncodedBlock> encode_manifest_block(
    const ManifestBlock& block,
    std::uint32_t maximum_bytes = kDefaultMaximumBlockBytes);
[[nodiscard]] Result<EncodedBlock> decode_manifest_block(
    std::span<const Byte> bytes,
    std::uint32_t maximum_bytes = kDefaultMaximumBlockBytes);
[[nodiscard]] Result<ManifestBlock> verify_manifest_block(
    std::span<const Byte> bytes, const BlockRef& expected,
    std::uint32_t maximum_bytes = kDefaultMaximumBlockBytes);

// Thread-safe protected-object catalog and inode reachability gate. Staging a
// block never makes it reachable. commit_inode performs a single fail-closed
// transition only after every block in the root graph exists, verifies, and
// has the exact receipt set required by its REP2/REP3 placement.
class ManifestStore {
 public:
  ManifestStore() noexcept;
  ~ManifestStore();
  ManifestStore(ManifestStore&&) noexcept;
  ManifestStore& operator=(ManifestStore&&) noexcept;
  ManifestStore(const ManifestStore&) = delete;
  ManifestStore& operator=(const ManifestStore&) = delete;

  [[nodiscard]] static Result<ManifestStore> create(ManifestConfig config);

  [[nodiscard]] Protection protection() const noexcept;
  [[nodiscard]] std::size_t required_replicas() const noexcept;

  [[nodiscard]] Result<BlockRef> stage_block(
      const ManifestBlock& block,
      std::span<const ReplicaTarget> placement);
  [[nodiscard]] Result<BlockRef> stage_encoded_block(
      std::span<const Byte> bytes,
      std::span<const ReplicaTarget> placement);

  [[nodiscard]] Result<bool> record_receipt(const DurableReceipt& receipt);
  [[nodiscard]] Result<bool> record_receipt(
      std::span<const Byte> encoded_receipt);

  [[nodiscard]] std::optional<BlockProtection> block_state(
      const BlockRef& block) const;
  [[nodiscard]] bool fully_protected(const BlockRef& block) const;

  [[nodiscard]] Result<InodeManifest> commit_inode(
      std::uint64_t inode, std::uint64_t expected_generation,
      const BlockRef& root);
  [[nodiscard]] std::optional<InodeManifest> inode_manifest(
      std::uint64_t inode) const;
  [[nodiscard]] Result<ManifestView> read_inode(std::uint64_t inode) const;

  [[nodiscard]] bool reachable(const BlockRef& block) const;
  [[nodiscard]] std::uint64_t namespace_sequence() const noexcept;

 private:
  struct Impl;
  explicit ManifestStore(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::manifest
