#pragma once

#include <harnessfs/backup/export/export.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::backup::chain {

using inventory::BackupRoot;
using inventory::Bytes;
using inventory::Digest256;
using inventory::Entry;
using inventory::Inventory;
using inventory::LogicalObjectId;
using inventory::Uuid;

inline constexpr std::uint16_t kManifestVersion = 1;
inline constexpr std::size_t kMaximumDeltaEntries =
    inventory::kMaximumInventoryEntries;

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  unsupported_version,
  malformed,
  noncanonical,
  resource_limit,
  invalid_signature,
  object_digest,
  missing_object,
  invalid_root,
  wrong_cluster,
  ordering,
  parent_mismatch,
  gap,
  fork,
  rollback,
  substitution,
  empty_incremental,
  incomplete,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::unsupported_version: return "unsupported_version";
    case Errc::malformed: return "malformed";
    case Errc::noncanonical: return "noncanonical";
    case Errc::resource_limit: return "resource_limit";
    case Errc::invalid_signature: return "invalid_signature";
    case Errc::object_digest: return "object_digest";
    case Errc::missing_object: return "missing_object";
    case Errc::invalid_root: return "invalid_root";
    case Errc::wrong_cluster: return "wrong_cluster";
    case Errc::ordering: return "ordering";
    case Errc::parent_mismatch: return "parent_mismatch";
    case Errc::gap: return "gap";
    case Errc::fork: return "fork";
    case Errc::rollback: return "rollback";
    case Errc::substitution: return "substitution";
    case Errc::empty_incremental: return "empty_incremental";
    case Errc::incomplete: return "incomplete";
  }
  return "unknown";
}

struct Error {
  Errc code{Errc::none};
  std::size_t index{};
  std::string detail;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc code, std::size_t index = 0,
                        std::string detail = {}) {
    Result result;
    result.error_ = {code, index, std::move(detail)};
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

enum class ManifestKind : std::uint8_t { full = 1, incremental = 2 };

struct Manifest {
  std::uint16_t version{kManifestVersion};
  ManifestKind kind{ManifestKind::full};
  std::uint64_t ordinal{};
  std::optional<Digest256> parent_manifest;
  Digest256 selected_root{};
  Digest256 inventory_digest{};
  Uuid cluster_uuid{};
  std::uint64_t namespace_sequence{};
  std::vector<Entry> upserts;
  std::vector<LogicalObjectId> removals;
  inventory::Signature signature;

  friend bool operator==(const Manifest&, const Manifest&) = default;
};

// A selected root is loaded from content-addressed bytes and verified without
// trusting an exporter's in-memory inventory.
struct Snapshot {
  Digest256 root_digest{};
  BackupRoot root;
  Inventory inventory;
};

[[nodiscard]] Errc validate(const Manifest&, bool require_signature = true)
    noexcept;
[[nodiscard]] Result<Bytes> signing_bytes(const Manifest&);
[[nodiscard]] Result<Bytes> encode(const Manifest&);
[[nodiscard]] Result<Manifest> decode(std::span<const std::uint8_t>);
[[nodiscard]] Digest256 digest(std::span<const std::uint8_t>) noexcept;

[[nodiscard]] Result<Snapshot> load_snapshot(
    const exporter::ObjectSink&, const Digest256& selected_root,
    const exporter::RootVerifier&);

// Full manifests may only start at a root with no selected-root parent.
[[nodiscard]] Result<Manifest> make_full(
    const Snapshot&, const exporter::RootSigner&);

// Incremental manifests are set differences. Reusing a logical identity with
// different content is a substitution, never an update.
[[nodiscard]] Result<Manifest> make_incremental(
    const Manifest& parent_manifest, const Snapshot& parent_snapshot,
    const Snapshot& next_snapshot, const exporter::RootSigner&);

}  // namespace harnessfs::backup::chain
