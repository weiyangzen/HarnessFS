#pragma once

#include <harnessfs/file/core/core.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::file::mutation {

using OperationId = std::array<core::Byte, 16>;

enum class MutationErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_inode,
  invalid_operation_id,
  invalid_argument,
  range_overflow,
  unsupported_fallocate_mode,
  no_visible_generation,
  no_space,
  operation_conflict,
  operation_aborted,
  unknown_operation,
  wrong_operation_kind,
  integrity_failure,
  immutable_conflict,
  publication_failure,
};

[[nodiscard]] constexpr std::string_view to_string(
    MutationErrc error) noexcept {
  switch (error) {
    case MutationErrc::none: return "none";
    case MutationErrc::invalid_config: return "invalid_config";
    case MutationErrc::invalid_inode: return "invalid_inode";
    case MutationErrc::invalid_operation_id: return "invalid_operation_id";
    case MutationErrc::invalid_argument: return "invalid_argument";
    case MutationErrc::range_overflow: return "range_overflow";
    case MutationErrc::unsupported_fallocate_mode:
      return "unsupported_fallocate_mode";
    case MutationErrc::no_visible_generation:
      return "no_visible_generation";
    case MutationErrc::no_space: return "no_space";
    case MutationErrc::operation_conflict: return "operation_conflict";
    case MutationErrc::operation_aborted: return "operation_aborted";
    case MutationErrc::unknown_operation: return "unknown_operation";
    case MutationErrc::wrong_operation_kind: return "wrong_operation_kind";
    case MutationErrc::integrity_failure: return "integrity_failure";
    case MutationErrc::immutable_conflict: return "immutable_conflict";
    case MutationErrc::publication_failure: return "publication_failure";
  }
  return "unknown";
}

struct MutationError {
  MutationErrc code{MutationErrc::none};
  std::uint64_t subject{};
  std::uint64_t expected{};
  std::uint64_t actual{};
  core::PublicationError publication{};

  friend bool operator==(const MutationError&, const MutationError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(MutationErrc code, std::uint64_t subject = 0,
                        std::uint64_t expected = 0,
                        std::uint64_t actual = 0,
                        core::PublicationError publication = {}) {
    Result result;
    result.error_ = {code, subject, expected, actual, std::move(publication)};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const MutationError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  MutationError error_{};
};

struct AllocationRange {
  std::uint64_t offset{};
  std::uint64_t length{};

  friend constexpr bool operator==(const AllocationRange&,
                                   const AllocationRange&) = default;
};

struct AdmissionUsage {
  std::uint64_t logical_bytes{};
  std::uint64_t raw_bytes{};

  friend constexpr bool operator==(const AdmissionUsage&,
                                   const AdmissionUsage&) = default;
};

enum class FallocateMode : std::uint32_t {
  allocate = 0,
  keep_size = 1U << 0U,
  punch_hole = 1U << 1U,
  collapse_range = 1U << 2U,
  zero_range = 1U << 3U,
  insert_range = 1U << 4U,
};

[[nodiscard]] constexpr FallocateMode operator|(FallocateMode left,
                                                FallocateMode right) noexcept {
  return static_cast<FallocateMode>(static_cast<std::uint32_t>(left) |
                                   static_cast<std::uint32_t>(right));
}

[[nodiscard]] constexpr bool has_flag(FallocateMode value,
                                      FallocateMode flag) noexcept {
  const auto bits = static_cast<std::uint32_t>(flag);
  return (static_cast<std::uint32_t>(value) & bits) == bits;
}

enum class MutationKind : std::uint8_t {
  open_truncate,
  truncate,
  append,
  sparse_write,
  fallocate,
};

struct MutationRequest {
  MutationKind kind{MutationKind::truncate};
  std::uint64_t inode{};
  std::uint64_t offset{};
  std::uint64_t length{};
  core::Bytes data;
  FallocateMode mode{FallocateMode::allocate};

  [[nodiscard]] static MutationRequest open_truncate(std::uint64_t inode);
  [[nodiscard]] static MutationRequest truncate(std::uint64_t inode,
                                                std::uint64_t size);
  [[nodiscard]] static MutationRequest append(std::uint64_t inode,
                                              core::Bytes data);
  [[nodiscard]] static MutationRequest sparse_write(std::uint64_t inode,
                                                    std::uint64_t offset,
                                                    core::Bytes data);
  [[nodiscard]] static MutationRequest fallocate(std::uint64_t inode,
                                                std::uint64_t offset,
                                                std::uint64_t length,
                                                FallocateMode mode);

  friend bool operator==(const MutationRequest&,
                         const MutationRequest&) = default;
};

struct MutationManifest {
  core::Manifest data;
  std::vector<AllocationRange> allocations;

  friend bool operator==(const MutationManifest&,
                         const MutationManifest&) = default;
};

// The integrity layer owns object and manifest identity. identify_manifest()
// must bind the logical size, ordered leaves, and allocation map; equal input
// must return equal identity and unequal input must not reuse an identity.
class IntegrityProvider {
 public:
  virtual ~IntegrityProvider() = default;
  [[nodiscard]] virtual core::Result<core::ExtentObject> seal_extent(
      core::Bytes payload) = 0;
  [[nodiscard]] virtual core::Result<core::ObjectId> identify_manifest(
      const MutationManifest& manifest) = 0;
};

struct MutationConfig {
  core::PublicationConfig publication{};
  std::uint64_t maximum_file_size{UINT64_MAX};
  std::uint64_t maximum_logical_allocation{UINT64_MAX};
  std::uint64_t maximum_raw_allocation{UINT64_MAX};
  std::uint64_t raw_bytes_per_logical_byte{1};
};

struct MutationView {
  core::FileGeneration generation;
  std::vector<AllocationRange> allocations;
  AdmissionUsage admission;

  friend bool operator==(const MutationView&, const MutationView&) = default;
};

struct PreparedMutation {
  OperationId operation{};
  std::uint64_t stage{};
  std::uint64_t expected_generation{};
  MutationManifest candidate;
  AdmissionUsage admission;
  bool replayed{};
  bool committed{};

  friend bool operator==(const PreparedMutation&,
                         const PreparedMutation&) = default;
};

struct CommitResult {
  MutationView visible;
  bool replayed{};

  friend bool operator==(const CommitResult&, const CommitResult&) = default;
};

// MutationCoordinator serializes preparation and publication for its inodes.
// Candidate allocation maps are immutable catalog objects selected by the same
// manifest root as file data, so observers receive one complete generation.
class MutationCoordinator {
 public:
  MutationCoordinator() noexcept;
  ~MutationCoordinator();
  MutationCoordinator(MutationCoordinator&&) noexcept;
  MutationCoordinator& operator=(MutationCoordinator&&) noexcept;
  MutationCoordinator(const MutationCoordinator&) = delete;
  MutationCoordinator& operator=(const MutationCoordinator&) = delete;

  [[nodiscard]] static Result<MutationCoordinator> create(
      IntegrityProvider& integrity, MutationConfig config = {});

  [[nodiscard]] core::Result<core::WriteAuthority> acquire_write(
      std::uint64_t inode);
  [[nodiscard]] core::Status elect(std::uint64_t proposed_term);
  [[nodiscard]] core::Status recover(std::uint64_t proposed_cluster_epoch);

  [[nodiscard]] Result<PreparedMutation> prepare(
      OperationId operation, MutationRequest request,
      core::WriteAuthority authority,
      std::span<const std::uint64_t> required_domains);
  [[nodiscard]] Result<bool> record_receipt(OperationId operation,
                                            std::uint64_t domain);
  [[nodiscard]] Result<CommitResult> commit(OperationId operation);
  [[nodiscard]] Result<bool> abort(OperationId operation);

  // Used by fsync/close and by O_SYNC/O_DSYNC write handling. Every presented
  // receipt is recorded before one fenced publication attempt.
  [[nodiscard]] Result<CommitResult> synchronize(
      OperationId operation, MutationRequest request,
      core::WriteAuthority authority,
      std::span<const std::uint64_t> required_domains,
      std::span<const std::uint64_t> durable_receipts);
  // The O_TRUNC wrapper never reports success until the empty generation is
  // fully protected and selected as the visible root.
  [[nodiscard]] Result<CommitResult> synchronized_open_truncate(
      OperationId operation, std::uint64_t inode,
      core::WriteAuthority authority,
      std::span<const std::uint64_t> required_domains,
      std::span<const std::uint64_t> durable_receipts);
  [[nodiscard]] Result<CommitResult> synchronized_write(
      OperationId operation, MutationRequest request,
      core::WriteAuthority authority,
      std::span<const std::uint64_t> required_domains,
      std::span<const std::uint64_t> durable_receipts);

  [[nodiscard]] Result<MutationView> visible(std::uint64_t inode) const;
  [[nodiscard]] core::Result<core::Bytes> read(
      std::uint64_t inode, std::uint64_t logical_offset,
      std::size_t length) const;
  [[nodiscard]] core::Result<core::Bytes> read_generation(
      std::uint64_t inode, std::uint64_t data_generation,
      std::uint64_t logical_offset, std::size_t length) const;
  [[nodiscard]] core::Bytes canonical_publication_bytes() const;
  [[nodiscard]] std::uint64_t namespace_sequence() const noexcept;

 private:
  struct Impl;
  explicit MutationCoordinator(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::file::mutation
