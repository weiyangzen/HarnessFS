#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::backup::inventory {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using Uuid = format::Uuid;

inline constexpr std::uint16_t kInventoryVersion = 1;
inline constexpr std::uint16_t kRootVersion = 1;
inline constexpr std::size_t kMaximumInventoryEntries = 4'000'000;
inline constexpr std::size_t kMaximumStateBytes = 64U * 1024U * 1024U;
inline constexpr std::size_t kEncodedEntryBytes = 1 + 32 + 8 + 8 + 32 + 8;
inline constexpr std::size_t kMinEncodedFeatureBytes = 4 + 1;

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  unsupported_version,
  malformed,
  noncanonical,
  resource_limit,
  duplicate_object,
  empty_inventory,
  invalid_boundary,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::unsupported_version: return "unsupported_version";
    case Errc::malformed: return "malformed";
    case Errc::noncanonical: return "noncanonical";
    case Errc::resource_limit: return "resource_limit";
    case Errc::duplicate_object: return "duplicate_object";
    case Errc::empty_inventory: return "empty_inventory";
    case Errc::invalid_boundary: return "invalid_boundary";
  }
  return "unknown";
}

struct Error {
  Errc code{Errc::none};
  std::size_t offset{};
  std::uint64_t detail{};
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc code, std::size_t offset = 0,
                        std::uint64_t detail = 0) {
    Result result;
    result.error_ = {code, offset, detail};
    return result;
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Error error_{};
};

enum class ObjectKind : std::uint8_t {
  metadata_checkpoint = 1,
  raft_tail = 2,
  namespace_metadata = 3,
  manifest_block = 4,
  content = 5,
  version_catalog = 6,
};

[[nodiscard]] constexpr bool is_known_object_kind(ObjectKind kind) noexcept {
  return kind >= ObjectKind::metadata_checkpoint &&
         kind <= ObjectKind::version_catalog;
}

[[nodiscard]] constexpr std::string_view to_string(ObjectKind kind) noexcept {
  switch (kind) {
    case ObjectKind::metadata_checkpoint: return "metadata_checkpoint";
    case ObjectKind::raft_tail: return "raft_tail";
    case ObjectKind::namespace_metadata: return "namespace_metadata";
    case ObjectKind::manifest_block: return "manifest_block";
    case ObjectKind::content: return "content";
    case ObjectKind::version_catalog: return "version_catalog";
  }
  return "unknown";
}

enum class HistoryMode : std::uint8_t {
  all = 0,
  pinned = 1,
  head = 2,
};

[[nodiscard]] constexpr std::string_view to_string(HistoryMode mode) noexcept {
  switch (mode) {
    case HistoryMode::all: return "all";
    case HistoryMode::pinned: return "pinned";
    case HistoryMode::head: return "head";
  }
  return "unknown";
}

[[nodiscard]] Result<HistoryMode> parse_history_mode(std::string_view text) noexcept;

struct RecoveryBoundary {
  std::uint64_t namespace_sequence{};
  std::uint64_t checkpoint_index{};
  std::uint64_t checkpoint_term{};
  std::uint64_t membership_epoch{};
  std::uint64_t raft_tail_first{};
  std::uint64_t raft_tail_last{};

  friend constexpr bool operator==(const RecoveryBoundary&,
                                   const RecoveryBoundary&) = default;
};

struct BoundState {
  Uuid cluster_uuid{};
  RecoveryBoundary boundary;
  std::vector<std::string> format_features;
  Bytes policy_catalog;
  Bytes identities;

  friend bool operator==(const BoundState&, const BoundState&) = default;
};

struct LogicalObjectId {
  ObjectKind kind{ObjectKind::content};
  Digest256 object_id{};
  std::uint64_t generation{};
  std::uint64_t extent_index{};

  friend constexpr bool operator==(const LogicalObjectId&,
                                   const LogicalObjectId&) = default;
  friend constexpr auto operator<=>(const LogicalObjectId&,
                                    const LogicalObjectId&) = default;
};

struct Entry {
  LogicalObjectId logical_id;
  Digest256 content_digest{};
  std::uint64_t byte_length{};

  friend constexpr bool operator==(const Entry&, const Entry&) = default;
  friend constexpr auto operator<=>(const Entry&, const Entry&) = default;
};

struct Inventory {
  std::uint16_t version{kInventoryVersion};
  BoundState state;
  std::optional<Digest256> parent_root;
  std::vector<Entry> entries;

  friend bool operator==(const Inventory&, const Inventory&) = default;
};

struct Signature {
  std::string signer_id;
  Bytes bytes;

  friend bool operator==(const Signature&, const Signature&) = default;
};

struct BackupRoot {
  std::uint16_t version{kRootVersion};
  BoundState state;
  std::optional<Digest256> parent_root;
  Digest256 inventory_digest{};
  Signature signature;

  friend bool operator==(const BackupRoot&, const BackupRoot&) = default;
};

// ============================================================================
// Canonical v2 Structural Backup Object Payloads (CRC32C-framed via format::v2)
// ============================================================================

inline constexpr std::array<Byte, 4> kMetadataCheckpointV2Magic{'H', 'F', 'B', 'C'};
inline constexpr std::array<Byte, 4> kRaftTailV2Magic{'H', 'F', 'B', 'T'};
inline constexpr std::array<Byte, 4> kNamespaceMetadataV2Magic{'H', 'F', 'B', 'N'};
inline constexpr std::array<Byte, 4> kBackupReceiptV2Magic{'H', 'F', 'B', 'K'};
inline constexpr format::SchemaVersion kBackupPayloadV2Version{2, 0};

struct MetadataCheckpointV2 {
  Uuid cluster_uuid{};
  std::uint64_t checkpoint_index{};
  std::uint64_t checkpoint_term{};
  std::uint64_t namespace_sequence{};
  std::uint64_t membership_epoch{};
  Digest256 namespace_object_id{};
  std::optional<Digest256> version_catalog_id{};
  Digest256 state_root_blake3{};

  friend bool operator==(const MetadataCheckpointV2&,
                         const MetadataCheckpointV2&) = default;
};

struct RaftTailLogEntryV2 {
  std::uint64_t index{};
  std::uint64_t term{};
  format::RaftCommandV2 command{};

  friend bool operator==(const RaftTailLogEntryV2&,
                         const RaftTailLogEntryV2&) = default;
};

struct RaftTailV2 {
  Uuid cluster_uuid{};
  std::uint64_t first_index{};
  std::uint64_t last_index{};
  std::uint64_t base_term{};
  std::vector<RaftTailLogEntryV2> entries{};

  friend bool operator==(const RaftTailV2&, const RaftTailV2&) = default;
};

struct NamespaceInodeV2 {
  std::uint64_t ino{};
  std::uint64_t inode_gen{};
  std::uint64_t data_gen{};
  std::uint64_t size_bytes{};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::optional<Digest256> head_version_id{};
  std::optional<Digest256> manifest_root{};
  std::string canonical_path{};

  friend bool operator==(const NamespaceInodeV2&,
                         const NamespaceInodeV2&) = default;
};

struct NamespaceMetadataV2 {
  Uuid cluster_uuid{};
  std::uint64_t namespace_sequence{};
  std::vector<NamespaceInodeV2> inodes{};

  friend bool operator==(const NamespaceMetadataV2&,
                         const NamespaceMetadataV2&) = default;
};

struct SignedBackupReceiptV2 {
  Uuid cluster_uuid{};
  Digest256 root_digest{};
  Digest256 inventory_digest{};
  std::optional<Digest256> manifest_digest{};
  std::uint64_t namespace_sequence{};
  HistoryMode history_mode{HistoryMode::all};
  std::uint64_t logical_objects{};
  std::uint64_t bytes_verified{};
  std::uint64_t completed_unix_seconds{};
  std::uint64_t signer_key_epoch{1};
  std::string signer_id{};
  platform::crypto::Ed25519Signature ed25519_sig{};

  friend bool operator==(const SignedBackupReceiptV2&,
                         const SignedBackupReceiptV2&) = default;
};

[[nodiscard]] Result<Bytes> encode_metadata_checkpoint_v2(
    const MetadataCheckpointV2& value);
[[nodiscard]] Result<MetadataCheckpointV2> decode_metadata_checkpoint_v2(
    std::span<const Byte> bytes);

[[nodiscard]] Result<Bytes> encode_raft_tail_v2(const RaftTailV2& value);
[[nodiscard]] Result<RaftTailV2> decode_raft_tail_v2(
    std::span<const Byte> bytes);

[[nodiscard]] Result<Bytes> encode_namespace_metadata_v2(
    const NamespaceMetadataV2& value);
[[nodiscard]] Result<NamespaceMetadataV2> decode_namespace_metadata_v2(
    std::span<const Byte> bytes);

[[nodiscard]] Result<Bytes> backup_receipt_signing_bytes(
    const SignedBackupReceiptV2& receipt);
[[nodiscard]] Result<Bytes> encode_backup_receipt_v2(
    const SignedBackupReceiptV2& receipt);
[[nodiscard]] Result<SignedBackupReceiptV2> decode_backup_receipt_v2(
    std::span<const Byte> bytes);

[[nodiscard]] bool state_declares_v2_payloads(const BoundState& state) noexcept;
[[nodiscard]] bool has_v2_frame_magic(std::span<const Byte> bytes) noexcept;

[[nodiscard]] Errc validate_boundary(const RecoveryBoundary&) noexcept;
[[nodiscard]] Errc validate_state(const BoundState&) noexcept;
[[nodiscard]] Errc validate_inventory(const Inventory&) noexcept;
[[nodiscard]] Errc validate_root(const BackupRoot&) noexcept;

[[nodiscard]] Result<Bytes> encode_inventory(const Inventory&);
[[nodiscard]] Result<Inventory> decode_inventory(std::span<const Byte>);
[[nodiscard]] Result<Bytes> root_signing_bytes(const BackupRoot&);
[[nodiscard]] Result<Bytes> encode_root(const BackupRoot&);
[[nodiscard]] Result<BackupRoot> decode_root(std::span<const Byte>);

[[nodiscard]] Digest256 digest(std::span<const Byte>) noexcept;
[[nodiscard]] std::string digest_hex(const Digest256&);
[[nodiscard]] Result<Digest256> parse_digest(std::string_view);

}  // namespace harnessfs::backup::inventory
