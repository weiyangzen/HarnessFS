#pragma once

#include <harnessfs/manifest/manifest.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::snapshot {

using Bytes = std::vector<std::uint8_t>;
using NamespaceSequence = std::uint64_t;
using SnapshotId = std::uint64_t;

enum class SnapshotErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_argument,
  stale_selection,
  already_exists,
  not_found,
  retained,
  counter_exhausted,
  resource_limit,
  topology_mismatch,
  unsupported_version,
  corrupt_journal,
  io_error,
};

[[nodiscard]] constexpr std::string_view to_string(
    SnapshotErrc error) noexcept {
  switch (error) {
    case SnapshotErrc::none: return "none";
    case SnapshotErrc::invalid_config: return "invalid_config";
    case SnapshotErrc::invalid_argument: return "invalid_argument";
    case SnapshotErrc::stale_selection: return "stale_selection";
    case SnapshotErrc::already_exists: return "already_exists";
    case SnapshotErrc::not_found: return "not_found";
    case SnapshotErrc::retained: return "retained";
    case SnapshotErrc::counter_exhausted: return "counter_exhausted";
    case SnapshotErrc::resource_limit: return "resource_limit";
    case SnapshotErrc::topology_mismatch: return "topology_mismatch";
    case SnapshotErrc::unsupported_version: return "unsupported_version";
    case SnapshotErrc::corrupt_journal: return "corrupt_journal";
    case SnapshotErrc::io_error: return "io_error";
  }
  return "unknown";
}

struct SnapshotError {
  SnapshotErrc code{SnapshotErrc::none};
  int system_error{};
  std::uint64_t detail{};

  friend constexpr bool operator==(const SnapshotError&,
                                   const SnapshotError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(SnapshotErrc code, int system_error = 0,
                        std::uint64_t detail = 0) {
    Result result;
    result.error_ = {code, system_error, detail};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const SnapshotError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  SnapshotError error_{};
};

struct Status {
  SnapshotError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == SnapshotErrc::none;
  }
};

// Storage topologies require at least two storage nodes. The limits are
// persisted in the first journal record so a restart cannot replay the same
// snapshot state under a different topology or resource contract.
struct SnapshotConfig {
  std::uint8_t storage_nodes{2};
  std::uint64_t topology_epoch{1};
  std::size_t maximum_snapshots{65'536};
  std::size_t maximum_metadata_keys{1'000'000};
  std::size_t maximum_metadata_versions{4'000'000};
  std::size_t maximum_changes_per_commit{65'536};
  std::size_t maximum_manifest_blocks_per_version{65'536};
  std::size_t maximum_name_bytes{255};
  std::size_t maximum_key_bytes{4'096};
  std::size_t maximum_value_bytes{1024U * 1024U};
  std::size_t maximum_journal_bytes{128U * 1024U * 1024U};

  friend constexpr bool operator==(const SnapshotConfig&,
                                   const SnapshotConfig&) = default;
};

// One version of a compact namespace metadata key. manifest_blocks contains
// the immutable root and all blocks reachable from it; physical locators are
// deliberately absent because repair and rebalance may change them.
struct MetadataImage {
  std::string key;
  bool present{true};
  Bytes value;
  std::vector<manifest::BlockRef> manifest_blocks;

  friend bool operator==(const MetadataImage&, const MetadataImage&) = default;
};

// All changes in one namespace sequence are one journal record. This keeps a
// multi-key namespace mutation atomic without making snapshot creation copy it.
struct NamespaceCommit {
  NamespaceSequence sequence{};
  std::vector<MetadataImage> changes;
};

struct SnapshotPin {
  SnapshotId id{};
  std::string name;
  NamespaceSequence namespace_sequence{};
  std::uint64_t committed_record{};

  friend bool operator==(const SnapshotPin&, const SnapshotPin&) = default;
};

struct SnapshotCreation {
  SnapshotPin pin;
  // This is a contractual work counter, not a timing surrogate. Creation
  // never visits a namespace version; journal_bytes is bounded by name length.
  std::size_t namespace_versions_examined{};
  std::size_t journal_bytes{};
};

struct VersionView {
  SnapshotPin pin;
  NamespaceSequence version_sequence{};
  MetadataImage image;
};

enum class MaintenanceKind : std::uint8_t {
  compaction = 1,
  repair,
  rebalance,
  upgrade,
};

struct CompactionReport {
  MaintenanceKind kind{MaintenanceKind::compaction};
  std::uint64_t maintenance_epoch{};
  NamespaceSequence before_sequence{};
  std::size_t versions_considered{};
  std::size_t versions_removed{};
  std::size_t retained_versions{};
};

// append() is an atomic durability boundary: on success the complete record is
// stable; on failure none of it is visible to load(). Production integrations
// bind this interface to the metadata Raft state machine. MemoryJournal is the
// deterministic reference implementation used by restart and fault tests.
class DurableJournal {
 public:
  virtual ~DurableJournal() = default;
  [[nodiscard]] virtual Result<Bytes> load() const = 0;
  [[nodiscard]] virtual Status append(std::span<const std::uint8_t> record) = 0;
};

class MemoryJournal final : public DurableJournal {
 public:
  MemoryJournal();
  explicit MemoryJournal(Bytes bytes);
  ~MemoryJournal() override;

  [[nodiscard]] Result<Bytes> load() const override;
  [[nodiscard]] Status append(std::span<const std::uint8_t> record) override;
  [[nodiscard]] Bytes bytes() const;
  void fail_next_append(int system_error);

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};

// Thread-safe namespace pin state machine. publish() and create() share one
// ordered journal and mutex, so a snapshot selects exactly one complete
// namespace sequence. Reads resolve MVCC versions at that immutable sequence.
class SnapshotCatalog final {
 public:
  [[nodiscard]] static Result<std::unique_ptr<SnapshotCatalog>> open(
      std::shared_ptr<DurableJournal> journal,
      SnapshotConfig config = {});
  ~SnapshotCatalog();

  SnapshotCatalog(const SnapshotCatalog&) = delete;
  SnapshotCatalog& operator=(const SnapshotCatalog&) = delete;

  [[nodiscard]] Status publish(const NamespaceCommit& commit);

  // expected_sequence is a linearizable precondition. If namespace state has
  // advanced, creation fails instead of silently pinning a different view.
  [[nodiscard]] Result<SnapshotCreation> create(
      std::string name, NamespaceSequence expected_sequence);
  [[nodiscard]] Status erase(std::string_view name);

  [[nodiscard]] std::optional<SnapshotPin> pin(
      std::string_view name) const;
  [[nodiscard]] std::vector<SnapshotPin> list_snapshots() const;
  [[nodiscard]] Result<VersionView> read(
      std::string_view snapshot_name, std::string_view metadata_key) const;

  [[nodiscard]] bool version_retained(
      std::string_view metadata_key,
      NamespaceSequence version_sequence) const;
  [[nodiscard]] bool manifest_retained(
      const manifest::BlockRef& block) const;

  // Only versions invisible to both the current namespace and every live pin
  // are removed. The complete prune set is journaled before memory changes.
  [[nodiscard]] Result<CompactionReport> compact(
      NamespaceSequence before_sequence, std::uint64_t maintenance_epoch);

  // Maintenance callers use this gate before deleting a specific metadata
  // version. All kinds share the same retention proof; a retained version
  // fails closed regardless of whether the caller is compaction, repair,
  // rebalance, or an upgrade migration.
  [[nodiscard]] Status reclaim_version(
      std::string_view metadata_key, NamespaceSequence version_sequence,
      MaintenanceKind kind, std::uint64_t maintenance_epoch);
  [[nodiscard]] Status maintenance_barrier(
      MaintenanceKind kind, std::uint64_t maintenance_epoch);

  [[nodiscard]] NamespaceSequence latest_sequence() const noexcept;
  [[nodiscard]] std::size_t snapshot_count() const noexcept;
  [[nodiscard]] std::size_t metadata_version_count() const noexcept;
  [[nodiscard]] std::uint8_t storage_nodes() const noexcept;
  [[nodiscard]] std::size_t required_metadata_replicas() const noexcept;
  [[nodiscard]] std::uint64_t maintenance_epoch(
      MaintenanceKind kind) const noexcept;

 private:
  struct Impl;
  explicit SnapshotCatalog(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::snapshot
