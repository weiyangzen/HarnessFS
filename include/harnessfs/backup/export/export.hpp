#pragma once

#include <harnessfs/backup/inventory/inventory.hpp>
#include <harnessfs/repair/verify/verify.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::backup::exporter {

using inventory::Bytes;
using inventory::Digest256;
using inventory::LogicalObjectId;
using inventory::Uuid;

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  source_unavailable,
  empty_backup,
  invalid_boundary,
  duplicate_object,
  wrong_cluster,
  boundary_mismatch,
  invalid_record,
  insufficient_verified_sources,
  reconstruction_failed,
  content_mismatch,
  sink_io,
  missing_object,
  corrupt_object,
  extra_object,
  immutable_conflict,
  progress_io,
  progress_conflict,
  malformed_inventory,
  invalid_signature,
  parent_mismatch,
  chain_cycle,
  resource_limit,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::source_unavailable: return "source_unavailable";
    case Errc::empty_backup: return "empty_backup";
    case Errc::invalid_boundary: return "invalid_boundary";
    case Errc::duplicate_object: return "duplicate_object";
    case Errc::wrong_cluster: return "wrong_cluster";
    case Errc::boundary_mismatch: return "boundary_mismatch";
    case Errc::invalid_record: return "invalid_record";
    case Errc::insufficient_verified_sources:
      return "insufficient_verified_sources";
    case Errc::reconstruction_failed: return "reconstruction_failed";
    case Errc::content_mismatch: return "content_mismatch";
    case Errc::sink_io: return "sink_io";
    case Errc::missing_object: return "missing_object";
    case Errc::corrupt_object: return "corrupt_object";
    case Errc::extra_object: return "extra_object";
    case Errc::immutable_conflict: return "immutable_conflict";
    case Errc::progress_io: return "progress_io";
    case Errc::progress_conflict: return "progress_conflict";
    case Errc::malformed_inventory: return "malformed_inventory";
    case Errc::invalid_signature: return "invalid_signature";
    case Errc::parent_mismatch: return "parent_mismatch";
    case Errc::chain_cycle: return "chain_cycle";
    case Errc::resource_limit: return "resource_limit";
  }
  return "unknown";
}

struct Error {
  Errc code{Errc::none};
  std::size_t object_index{};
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
  static Result failure(Errc code, std::size_t object_index = 0,
                        std::string detail = {}) {
    Result result;
    result.error_ = {code, object_index, std::move(detail)};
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

struct ReachableObject {
  LogicalObjectId logical_id;
  repair::verify::RecordExpectation expectation;
  std::vector<std::optional<repair::verify::Candidate>> candidates;
  // Frozen logical edges from checkpoint -> tail/namespace -> manifests ->
  // content. Physical locators and shards never appear in this graph.
  std::vector<LogicalObjectId> references;
};

struct PinnedBackup {
  inventory::BoundState state;
  std::vector<ReachableObject> reachable_objects;
  std::vector<LogicalObjectId> roots;
};

// pin() is the sole live-cluster call made by Exporter. Implementations must
// atomically return one immutable namespace view and frozen physical
// expectations. Exporter has no mutation method and never copies raw segments.
class Source {
 public:
  virtual ~Source() = default;
  [[nodiscard]] virtual Result<PinnedBackup> pin(
      std::uint64_t expected_namespace_sequence) = 0;
};

class ObjectSink {
 public:
  virtual ~ObjectSink() = default;
  [[nodiscard]] virtual Result<std::optional<Bytes>> get(
      const Digest256& digest) const = 0;
  // put is create-if-absent and idempotent for equal bytes. Different bytes at
  // an existing address fail immutable_conflict.
  [[nodiscard]] virtual Result<bool> put(
      const Digest256& digest, std::span<const std::uint8_t> bytes) = 0;
  [[nodiscard]] virtual Result<std::vector<Digest256>> list() const = 0;
  [[nodiscard]] virtual Result<std::optional<Digest256>> published_root()
      const = 0;
  // Atomically replaces no root, or exactly parent, with root_digest.
  [[nodiscard]] virtual Result<bool> publish_root(
      const Digest256& root_digest,
      const std::optional<Digest256>& parent) = 0;
};

class MemoryObjectSink final : public ObjectSink {
 public:
  MemoryObjectSink();
  ~MemoryObjectSink() override;
  [[nodiscard]] Result<std::optional<Bytes>> get(
      const Digest256&) const override;
  [[nodiscard]] Result<bool> put(
      const Digest256&, std::span<const std::uint8_t>) override;
  [[nodiscard]] Result<std::vector<Digest256>> list() const override;
  [[nodiscard]] Result<std::optional<Digest256>> published_root()
      const override;
  [[nodiscard]] Result<bool> publish_root(
      const Digest256&, const std::optional<Digest256>&) override;
  void erase_for_test(const Digest256&);
  void corrupt_for_test(const Digest256&);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// A repository-neutral mounted-directory sink. Objects are immutable files
// named by BLAKE3 digest; publication uses a flushed same-directory rename.
// The directory may itself be an SSH/S3/FUSE/removable-storage mount.
class DirectoryObjectSink final : public ObjectSink {
 public:
  [[nodiscard]] static Result<std::unique_ptr<DirectoryObjectSink>> open(
      std::filesystem::path repository, bool create);
  ~DirectoryObjectSink() override;
  DirectoryObjectSink(const DirectoryObjectSink&) = delete;
  DirectoryObjectSink& operator=(const DirectoryObjectSink&) = delete;

  [[nodiscard]] Result<std::optional<Bytes>> get(
      const Digest256&) const override;
  [[nodiscard]] Result<bool> put(
      const Digest256&, std::span<const std::uint8_t>) override;
  [[nodiscard]] Result<std::vector<Digest256>> list() const override;
  [[nodiscard]] Result<std::optional<Digest256>> published_root()
      const override;
  [[nodiscard]] Result<bool> publish_root(
      const Digest256&, const std::optional<Digest256>&) override;

 private:
  struct Impl;
  explicit DirectoryObjectSink(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

struct ProgressState {
  Digest256 session{};
  std::vector<LogicalObjectId> completed;

  friend bool operator==(const ProgressState&, const ProgressState&) = default;
};

class ProgressStore {
 public:
  virtual ~ProgressStore() = default;
  [[nodiscard]] virtual Result<std::optional<ProgressState>> load() const = 0;
  [[nodiscard]] virtual Result<bool> store(const ProgressState&) = 0;
  [[nodiscard]] virtual Result<bool> clear() = 0;
};

class MemoryProgressStore final : public ProgressStore {
 public:
  [[nodiscard]] Result<std::optional<ProgressState>> load() const override;
  [[nodiscard]] Result<bool> store(const ProgressState&) override;
  [[nodiscard]] Result<bool> clear() override;

 private:
  std::optional<ProgressState> state_;
};

// Crash-durable progress with checksummed canonical contents and atomic
// replacement. A corrupt or foreign session never silently restarts at zero.
class FileProgressStore final : public ProgressStore {
 public:
  [[nodiscard]] static Result<std::unique_ptr<FileProgressStore>> open(
      std::filesystem::path path);
  ~FileProgressStore() override;
  FileProgressStore(const FileProgressStore&) = delete;
  FileProgressStore& operator=(const FileProgressStore&) = delete;

  [[nodiscard]] Result<std::optional<ProgressState>> load() const override;
  [[nodiscard]] Result<bool> store(const ProgressState&) override;
  [[nodiscard]] Result<bool> clear() override;

 private:
  struct Impl;
  explicit FileProgressStore(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

class RootSigner {
 public:
  virtual ~RootSigner() = default;
  [[nodiscard]] virtual std::string_view signer_id() const noexcept = 0;
  [[nodiscard]] virtual Result<Bytes> sign(
      std::span<const std::uint8_t> canonical_root) const = 0;
};

class RootVerifier {
 public:
  virtual ~RootVerifier() = default;
  [[nodiscard]] virtual bool verify(
      std::string_view signer_id,
      std::span<const std::uint8_t> canonical_root,
      std::span<const std::uint8_t> signature) const noexcept = 0;
};

struct ExportRequest {
  std::uint64_t expected_namespace_sequence{};
  std::optional<Digest256> parent_root;
};

struct ExportReport {
  Digest256 root_digest{};
  Digest256 inventory_digest{};
  std::size_t logical_objects{};
  std::size_t objects_written{};
  std::size_t objects_resumed{};
  std::uint64_t bytes_verified{};
};

class Exporter final {
 public:
  [[nodiscard]] Result<ExportReport> run(
      const ExportRequest&, Source&, ObjectSink&, ProgressStore&,
      const RootSigner&) const;
};

struct VerificationExpectation {
  Uuid cluster_uuid{};
  std::optional<inventory::RecoveryBoundary> boundary;
  bool reject_extra_objects{true};
};

struct VerificationReport {
  Digest256 root_digest{};
  std::size_t roots_verified{};
  std::size_t logical_objects{};
  std::size_t unique_content_objects{};
  std::uint64_t bytes_verified{};
};

// Verifies the complete published parent chain. Every root signature and
// inventory binding is checked, every referenced byte object is rehashed, and
// strict mode rejects any sink object not reachable from that chain.
[[nodiscard]] Result<VerificationReport> verify_repository(
    const ObjectSink&, const VerificationExpectation&, const RootVerifier&);

}  // namespace harnessfs::backup::exporter
