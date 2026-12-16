#pragma once

#include <harnessfs/backup/chain/chain.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::backup::sink {

using chain::Bytes;
using chain::Digest256;

enum class Errc : std::uint8_t {
  none = 0,
  unavailable,
  lost_reply,
  invalid_argument,
  object_digest,
  immutable_conflict,
  missing_object,
  corrupt_object,
  malformed_manifest,
  invalid_signature,
  ordering,
  parent_mismatch,
  gap,
  fork,
  rollback,
  substitution,
  incomplete,
  extra_object,
  resource_limit,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::unavailable: return "unavailable";
    case Errc::lost_reply: return "lost_reply";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::object_digest: return "object_digest";
    case Errc::immutable_conflict: return "immutable_conflict";
    case Errc::missing_object: return "missing_object";
    case Errc::corrupt_object: return "corrupt_object";
    case Errc::malformed_manifest: return "malformed_manifest";
    case Errc::invalid_signature: return "invalid_signature";
    case Errc::ordering: return "ordering";
    case Errc::parent_mismatch: return "parent_mismatch";
    case Errc::gap: return "gap";
    case Errc::fork: return "fork";
    case Errc::rollback: return "rollback";
    case Errc::substitution: return "substitution";
    case Errc::incomplete: return "incomplete";
    case Errc::extra_object: return "extra_object";
    case Errc::resource_limit: return "resource_limit";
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

struct RepositoryStatus {
  std::optional<Digest256> head;
  std::size_t object_count{};
  std::size_t manifest_count{};
};

struct PutReceipt {
  Digest256 digest{};
  bool stored{};
};

struct CommitReceipt {
  Digest256 manifest_digest{};
  std::uint64_t ordinal{};
  bool committed{};
};

class Protocol {
 public:
  virtual ~Protocol() = default;
  [[nodiscard]] virtual Result<RepositoryStatus> status() const = 0;
  [[nodiscard]] virtual Result<std::optional<Bytes>> get_object(
      const Digest256&) const = 0;
  [[nodiscard]] virtual Result<std::optional<Bytes>> get_manifest(
      const Digest256&) const = 0;
  [[nodiscard]] virtual Result<std::vector<Digest256>> list_objects() const = 0;
  [[nodiscard]] virtual Result<std::vector<Digest256>> list_manifests() const = 0;
  [[nodiscard]] virtual Result<PutReceipt> put_object(
      const Digest256&, std::span<const std::uint8_t>) = 0;
  [[nodiscard]] virtual Result<CommitReceipt> commit(
      const Digest256& manifest_digest,
      std::span<const std::uint8_t> manifest_bytes) = 0;
};

struct VerifiedRoot {
  Digest256 manifest_digest{};
  Digest256 selected_root{};
  Digest256 inventory_digest{};
  std::uint64_t ordinal{};
  std::uint64_t namespace_sequence{};
  std::vector<inventory::Entry> entries;
};

struct VerificationReport {
  Digest256 head{};
  std::vector<VerifiedRoot> roots;
  std::size_t object_references{};
  std::size_t unique_objects{};
  std::size_t deduplicated_references{};
  std::uint64_t bytes_verified{};
};

[[nodiscard]] Result<VerificationReport> verify_repository(
    const Protocol&, const exporter::RootVerifier& trust,
    bool reject_extra_objects = true);

class MemorySink final : public Protocol {
 public:
  explicit MemorySink(const exporter::RootVerifier& trust);
  ~MemorySink() override;
  MemorySink(const MemorySink&) = delete;
  MemorySink& operator=(const MemorySink&) = delete;

  [[nodiscard]] Result<RepositoryStatus> status() const override;
  [[nodiscard]] Result<std::optional<Bytes>> get_object(
      const Digest256&) const override;
  [[nodiscard]] Result<std::optional<Bytes>> get_manifest(
      const Digest256&) const override;
  [[nodiscard]] Result<std::vector<Digest256>> list_objects() const override;
  [[nodiscard]] Result<std::vector<Digest256>> list_manifests() const override;
  [[nodiscard]] Result<PutReceipt> put_object(
      const Digest256&, std::span<const std::uint8_t>) override;
  [[nodiscard]] Result<CommitReceipt> commit(
      const Digest256&, std::span<const std::uint8_t>) override;

  void erase_object_for_test(const Digest256&);
  void corrupt_object_for_test(const Digest256&);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Durable mounted-directory Protocol sink with sibling `.staging/` outside
// `objects/` and `manifests/`, RepositoryLock flock mutual exclusion,
// parent-dir sync, and startup orphan sweep.
class DirectorySink final : public Protocol {
 public:
  [[nodiscard]] static Result<std::unique_ptr<DirectorySink>> open(
      std::filesystem::path repository, const exporter::RootVerifier& trust,
      bool create);
  ~DirectorySink() override;
  DirectorySink(const DirectorySink&) = delete;
  DirectorySink& operator=(const DirectorySink&) = delete;

  [[nodiscard]] Result<RepositoryStatus> status() const override;
  [[nodiscard]] Result<std::optional<Bytes>> get_object(
      const Digest256&) const override;
  [[nodiscard]] Result<std::optional<Bytes>> get_manifest(
      const Digest256&) const override;
  [[nodiscard]] Result<std::vector<Digest256>> list_objects() const override;
  [[nodiscard]] Result<std::vector<Digest256>> list_manifests() const override;
  [[nodiscard]] Result<PutReceipt> put_object(
      const Digest256&, std::span<const std::uint8_t>) override;
  [[nodiscard]] Result<CommitReceipt> commit(
      const Digest256&, std::span<const std::uint8_t>) override;

  [[nodiscard]] std::filesystem::path staging_directory() const;
  [[nodiscard]] std::size_t swept_orphans_on_open() const noexcept;

 private:
  struct Impl;
  explicit DirectorySink(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

struct UploadReport {
  Digest256 manifest_digest{};
  std::size_t objects_written{};
  std::size_t objects_resumed{};
  std::uint64_t bytes_checked{};
  bool committed{};
};

class Uploader {
 public:
  [[nodiscard]] Result<UploadReport> upload(
      std::span<const std::uint8_t> manifest,
      const exporter::ObjectSink& source, Protocol& remote) const;
};

}  // namespace harnessfs::backup::sink
