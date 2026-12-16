#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::file::core {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using ObjectId = std::array<Byte, 32>;

inline constexpr std::uint16_t kCanonicalFormatVersion = 1;
inline constexpr std::uint16_t kManifestFormatVersion = 1;
inline constexpr std::uint32_t kMaximumExtentSize = 4U * 1024U * 1024U;

enum class PublicationErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_inode,
  invalid_argument,
  empty_protection_set,
  invalid_protection_domain,
  unknown_extent,
  immutable_conflict,
  malformed_manifest,
  unknown_stage,
  unexpected_receipt,
  incomplete_protection,
  stale_cluster_epoch,
  stale_term,
  stale_write_epoch,
  wrong_authority_inode,
  term_not_increasing,
  cluster_epoch_not_increasing,
  generation_conflict,
  counter_exhausted,
  no_visible_generation,
  resource_limit,
};

[[nodiscard]] constexpr std::string_view to_string(
    PublicationErrc error) noexcept {
  switch (error) {
    case PublicationErrc::none: return "none";
    case PublicationErrc::invalid_config: return "invalid_config";
    case PublicationErrc::invalid_inode: return "invalid_inode";
    case PublicationErrc::invalid_argument: return "invalid_argument";
    case PublicationErrc::empty_protection_set: return "empty_protection_set";
    case PublicationErrc::invalid_protection_domain:
      return "invalid_protection_domain";
    case PublicationErrc::unknown_extent: return "unknown_extent";
    case PublicationErrc::immutable_conflict: return "immutable_conflict";
    case PublicationErrc::malformed_manifest: return "malformed_manifest";
    case PublicationErrc::unknown_stage: return "unknown_stage";
    case PublicationErrc::unexpected_receipt: return "unexpected_receipt";
    case PublicationErrc::incomplete_protection: return "incomplete_protection";
    case PublicationErrc::stale_cluster_epoch: return "stale_cluster_epoch";
    case PublicationErrc::stale_term: return "stale_term";
    case PublicationErrc::stale_write_epoch: return "stale_write_epoch";
    case PublicationErrc::wrong_authority_inode:
      return "wrong_authority_inode";
    case PublicationErrc::term_not_increasing: return "term_not_increasing";
    case PublicationErrc::cluster_epoch_not_increasing:
      return "cluster_epoch_not_increasing";
    case PublicationErrc::generation_conflict: return "generation_conflict";
    case PublicationErrc::counter_exhausted: return "counter_exhausted";
    case PublicationErrc::no_visible_generation:
      return "no_visible_generation";
    case PublicationErrc::resource_limit: return "resource_limit";
  }
  return "unknown";
}

struct PublicationError {
  PublicationErrc code{PublicationErrc::none};
  std::uint64_t subject{};
  std::uint64_t expected{};
  std::uint64_t actual{};
  std::vector<std::uint64_t> details;

  friend bool operator==(const PublicationError&,
                         const PublicationError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(PublicationErrc code, std::uint64_t subject = 0,
                        std::uint64_t expected = 0,
                        std::uint64_t actual = 0,
                        std::vector<std::uint64_t> details = {}) {
    Result result;
    result.error_ = {code, subject, expected, actual, std::move(details)};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const PublicationError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  PublicationError error_{};
};

struct Status {
  PublicationError error{};
  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == PublicationErrc::none;
  }
};

struct ObjectKey {
  ObjectId content_id{};
  std::uint64_t object_generation{};

  friend constexpr bool operator==(const ObjectKey&,
                                   const ObjectKey&) = default;
  friend constexpr auto operator<=>(const ObjectKey&,
                                    const ObjectKey&) = default;
};

// The integrity layer supplies content_id and content_root after checking the
// object. This catalog adds the publication invariant: a logical object key is
// insert-only and can never be rebound to different bytes or metadata.
struct ExtentObject {
  ObjectKey key;
  ObjectId content_root{};
  Bytes payload;

  friend bool operator==(const ExtentObject&, const ExtentObject&) = default;
};

struct ManifestLeaf {
  ObjectKey extent;
  std::uint64_t logical_offset{};
  std::uint64_t logical_length{};
  ObjectId content_root{};

  friend constexpr bool operator==(const ManifestLeaf&,
                                   const ManifestLeaf&) = default;
};

struct Manifest {
  ObjectId root{};
  std::uint64_t logical_size{};
  std::vector<ManifestLeaf> leaves;

  friend bool operator==(const Manifest&, const Manifest&) = default;
};

struct PublicationConfig {
  std::uint64_t cluster_epoch{1};
  std::uint64_t term{1};
  // Retained in canonical state for byte agreement with the publication model.
  std::uint64_t cleanup_grace_sequences{1};
  std::size_t maximum_manifest_extents{65'536};
};

struct ControlAuthority {
  std::uint64_t cluster_epoch{};
  std::uint64_t term{};

  friend constexpr bool operator==(const ControlAuthority&,
                                   const ControlAuthority&) = default;
};

struct WriteAuthority {
  std::uint64_t cluster_epoch{};
  std::uint64_t term{};
  std::uint64_t inode{};
  std::uint64_t write_epoch{};

  [[nodiscard]] constexpr ControlAuthority control() const noexcept {
    return {cluster_epoch, term};
  }
  friend constexpr bool operator==(const WriteAuthority&,
                                   const WriteAuthority&) = default;
};

struct StagedGeneration {
  std::uint64_t id{};
  std::uint64_t inode{};
  Manifest manifest;
  Bytes manifest_bytes;
  std::set<std::uint64_t> required_domains;
  std::set<std::uint64_t> durable_receipts;

  [[nodiscard]] bool fully_protected() const noexcept;
  [[nodiscard]] std::vector<std::uint64_t> missing_domains() const;
  friend bool operator==(const StagedGeneration&,
                         const StagedGeneration&) = default;
};

struct FileGeneration {
  std::uint64_t inode{};
  std::uint64_t data_generation{};
  Manifest manifest;
  Bytes manifest_bytes;
  std::uint64_t published_at_sequence{};

  friend bool operator==(const FileGeneration&,
                         const FileGeneration&) = default;
};

// Deterministic encoding used as the opaque manifest payload in the reference
// publication model. Callers use the protected root as identity; this function
// does not claim to calculate that cryptographic identity.
[[nodiscard]] Bytes encode_manifest(const Manifest& manifest);

// PublicationCore is a thread-safe, deterministic state machine. Registered
// objects and staged roots are deliberately absent from namespace lookups.
// publish() performs one fenced compare-and-swap while holding the state lock,
// so every observer receives either the complete old generation or the
// complete new generation.
class PublicationCore {
 public:
  PublicationCore() noexcept;
  ~PublicationCore();
  PublicationCore(PublicationCore&&) noexcept;
  PublicationCore& operator=(PublicationCore&&) noexcept;
  PublicationCore(const PublicationCore&) = delete;
  PublicationCore& operator=(const PublicationCore&) = delete;

  [[nodiscard]] static Result<PublicationCore> create(
      PublicationConfig config = {});

  [[nodiscard]] Result<bool> register_extent(ExtentObject extent);
  // required_domains is the complete selected layout for every object in the
  // generation, including the immutable manifest object.
  [[nodiscard]] Result<StagedGeneration> stage(
      std::uint64_t inode, Manifest manifest,
      std::span<const std::uint64_t> required_domains);
  // The storage layer calls this only after verifying that domain durably
  // sealed its complete share of the staged extents and manifest blocks.
  [[nodiscard]] Result<bool> record_receipt(std::uint64_t stage,
                                            std::uint64_t domain);
  [[nodiscard]] Result<StagedGeneration> discard_stage(std::uint64_t stage);

  [[nodiscard]] Result<WriteAuthority> acquire_write(std::uint64_t inode);
  [[nodiscard]] Status elect(std::uint64_t proposed_term);
  [[nodiscard]] Status recover(std::uint64_t proposed_cluster_epoch);
  [[nodiscard]] Result<FileGeneration> publish(
      std::uint64_t stage, std::uint64_t expected_generation,
      WriteAuthority authority);

  [[nodiscard]] std::optional<StagedGeneration> stage_state(
      std::uint64_t stage) const;
  [[nodiscard]] std::optional<FileGeneration> visible(
      std::uint64_t inode) const;
  [[nodiscard]] std::optional<FileGeneration> generation(
      std::uint64_t inode, std::uint64_t data_generation) const;
  [[nodiscard]] Result<Bytes> read(std::uint64_t inode,
                                   std::uint64_t logical_offset,
                                   std::size_t length) const;
  [[nodiscard]] Result<Bytes> read_generation(std::uint64_t inode,
                                              std::uint64_t data_generation,
                                              std::uint64_t logical_offset,
                                              std::size_t length) const;
  [[nodiscard]] bool extent_reachable(const ObjectKey& extent) const;
  [[nodiscard]] bool manifest_root_reachable(const ObjectId& root) const;

  [[nodiscard]] std::uint64_t cluster_epoch() const noexcept;
  [[nodiscard]] std::uint64_t term() const noexcept;
  [[nodiscard]] std::uint64_t namespace_sequence() const noexcept;
  [[nodiscard]] ControlAuthority control_authority() const noexcept;

  // Byte-for-byte compatible with PublicationModel::canonical_bytes() for the
  // construction/publication surface implemented by this core.
  [[nodiscard]] Bytes canonical_bytes() const;

 private:
  struct Impl;
  explicit PublicationCore(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::file::core
