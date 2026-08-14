#pragma once

#include <harnessfs/format/schemas.hpp>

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
  raft_tail,
  namespace_metadata,
  manifest_block,
  content,
};

[[nodiscard]] constexpr std::string_view to_string(ObjectKind kind) noexcept {
  switch (kind) {
    case ObjectKind::metadata_checkpoint: return "metadata_checkpoint";
    case ObjectKind::raft_tail: return "raft_tail";
    case ObjectKind::namespace_metadata: return "namespace_metadata";
    case ObjectKind::manifest_block: return "manifest_block";
    case ObjectKind::content: return "content";
  }
  return "unknown";
}

struct RecoveryBoundary {
  std::uint64_t namespace_sequence{};
  std::uint64_t checkpoint_index{};
  std::uint64_t checkpoint_term{};
  std::uint64_t membership_epoch{};
  // Both are zero for a checkpoint exactly at namespace_sequence. Otherwise
  // they must describe the complete contiguous suffix checkpoint+1..sequence.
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

// Logical identity is independent of the content-addressed sink key. Two
// distinct logical extents may contain equal bytes and still occur once each.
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

[[nodiscard]] Errc validate_boundary(const RecoveryBoundary&) noexcept;
[[nodiscard]] Errc validate_state(const BoundState&) noexcept;
[[nodiscard]] Errc validate_inventory(const Inventory&) noexcept;
[[nodiscard]] Errc validate_root(const BackupRoot&) noexcept;

// Encoders accept only canonical input. Decoders round-trip the encoding and
// reject unknown kinds, duplicate/unsorted entries, trailing bytes, and
// unbounded fields.
[[nodiscard]] Result<Bytes> encode_inventory(const Inventory&);
[[nodiscard]] Result<Inventory> decode_inventory(std::span<const Byte>);
[[nodiscard]] Result<Bytes> root_signing_bytes(const BackupRoot&);
[[nodiscard]] Result<Bytes> encode_root(const BackupRoot&);
[[nodiscard]] Result<BackupRoot> decode_root(std::span<const Byte>);

// BLAKE3-256, shared with manifests, is the sole content-address function.
[[nodiscard]] Digest256 digest(std::span<const Byte>) noexcept;
[[nodiscard]] std::string digest_hex(const Digest256&);
[[nodiscard]] Result<Digest256> parse_digest(std::string_view);

}  // namespace harnessfs::backup::inventory
