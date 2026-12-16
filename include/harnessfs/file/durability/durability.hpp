#pragma once

#include <harnessfs/file/mutation/mutation.hpp>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::file::durability {

enum class DurabilityErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_metadata,
  operation_conflict,
  dirty_generation_exists,
  unknown_operation,
  receipt_mismatch,
  incomplete_receipts,
  boundary_conflict,
  mutation_failure,
  mixed_generation,
  reply_lost,
  invalid_recovery_image,
  stale_recovery_epoch,
};

[[nodiscard]] constexpr std::string_view to_string(
    DurabilityErrc error) noexcept {
  switch (error) {
    case DurabilityErrc::none: return "none";
    case DurabilityErrc::invalid_config: return "invalid_config";
    case DurabilityErrc::invalid_metadata: return "invalid_metadata";
    case DurabilityErrc::operation_conflict: return "operation_conflict";
    case DurabilityErrc::dirty_generation_exists:
      return "dirty_generation_exists";
    case DurabilityErrc::unknown_operation: return "unknown_operation";
    case DurabilityErrc::receipt_mismatch: return "receipt_mismatch";
    case DurabilityErrc::incomplete_receipts: return "incomplete_receipts";
    case DurabilityErrc::boundary_conflict: return "boundary_conflict";
    case DurabilityErrc::mutation_failure: return "mutation_failure";
    case DurabilityErrc::mixed_generation: return "mixed_generation";
    case DurabilityErrc::reply_lost: return "reply_lost";
    case DurabilityErrc::invalid_recovery_image:
      return "invalid_recovery_image";
    case DurabilityErrc::stale_recovery_epoch:
      return "stale_recovery_epoch";
  }
  return "unknown";
}

struct DurabilityError {
  DurabilityErrc code{DurabilityErrc::none};
  std::uint64_t subject{};
  std::uint64_t expected{};
  std::uint64_t actual{};
  mutation::MutationError mutation{};
  std::vector<std::uint64_t> details;

  friend bool operator==(const DurabilityError&,
                         const DurabilityError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(DurabilityErrc code, std::uint64_t subject = 0,
                        std::uint64_t expected = 0,
                        std::uint64_t actual = 0,
                        mutation::MutationError mutation = {},
                        std::vector<std::uint64_t> details = {}) {
    Result result;
    result.error_ = {code, subject, expected, actual, std::move(mutation),
                     std::move(details)};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const DurabilityError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  DurabilityError error_{};
};

// These bits describe metadata dirtied by the staged data generation. Size and
// allocation changes are data-dependent and cannot be omitted by fdatasync or
// O_DSYNC. Timestamps and independent inode attributes may be deferred there.
enum class Metadata : std::uint8_t {
  none = 0,
  data_dependent = 1U << 0U,
  timestamps = 1U << 1U,
  independent_attributes = 1U << 2U,
};

[[nodiscard]] constexpr Metadata operator|(Metadata left,
                                           Metadata right) noexcept {
  return static_cast<Metadata>(static_cast<std::uint8_t>(left) |
                               static_cast<std::uint8_t>(right));
}

[[nodiscard]] constexpr Metadata operator&(Metadata left,
                                           Metadata right) noexcept {
  return static_cast<Metadata>(static_cast<std::uint8_t>(left) &
                               static_cast<std::uint8_t>(right));
}

[[nodiscard]] constexpr Metadata operator~(Metadata value) noexcept {
  return static_cast<Metadata>(~static_cast<std::uint8_t>(value));
}

enum class OpenMode : std::uint8_t {
  ordinary,
  sync,
  dsync,
};

enum class Boundary : std::uint8_t {
  fsync,
  fdatasync,
  sync_write,
  dsync_write,
  close,
};

enum class ReplyDisposition : std::uint8_t {
  delivered,
  lost,
};

// A storage-domain proof is accepted only if it names the complete candidate
// generation. sealed_extents is canonical (strictly sorted and unique), and
// the manifest root itself must have reached durable sealed storage.
struct GenerationReceipt {
  mutation::OperationId operation{};
  std::uint64_t stage{};
  std::uint64_t inode{};
  std::uint64_t data_generation{};
  std::uint64_t domain{};
  core::ObjectId manifest_root{};
  std::vector<core::ObjectKey> sealed_extents;
  bool manifest_root_durable{};

  friend bool operator==(const GenerationReceipt&,
                         const GenerationReceipt&) = default;
};

struct PreparedPublication {
  mutation::OperationId operation{};
  std::uint64_t stage{};
  std::uint64_t inode{};
  std::uint64_t expected_generation{};
  std::uint64_t data_generation{};
  core::ObjectId manifest_root{};
  std::vector<core::ObjectKey> expected_extents;
  std::vector<std::uint64_t> required_domains;
  Metadata dirty_metadata{Metadata::none};
  OpenMode mode{OpenMode::ordinary};
  bool replayed{};
  bool committed{};

  friend bool operator==(const PreparedPublication&,
                         const PreparedPublication&) = default;
};

struct BoundaryResult {
  mutation::OperationId operation{};
  Boundary boundary{Boundary::fsync};
  std::uint64_t inode{};
  std::uint64_t data_generation{};
  core::ObjectId manifest_root{};
  std::vector<std::uint64_t> receipted_domains;
  Metadata committed_metadata{Metadata::none};
  Metadata deferred_metadata{Metadata::none};
  bool data_durable{};
  bool manifest_root_durable{};
  bool manifest_root_quorum_committed{};
  // close publishes through the same protected commit but is not the POSIX
  // durability acknowledgement applications obtain from fsync/fdatasync.
  bool application_durability_confirmed{};
  bool replayed{};

  friend bool operator==(const BoundaryResult&,
                         const BoundaryResult&) = default;
};

struct RecoveryRecord {
  mutation::OperationId operation{};
  mutation::MutationRequest request;
  std::vector<std::uint64_t> required_domains;
  Metadata dirty_metadata{Metadata::none};
  OpenMode mode{OpenMode::ordinary};
  Boundary boundary{Boundary::fsync};
  BoundaryResult committed;

  friend bool operator==(const RecoveryRecord&, const RecoveryRecord&) =
      default;
};

// Only completed receipt-to-root transactions enter this image. A crash drops
// every merely staged generation; sealed objects then remain invisible orphans.
struct RecoveryImage {
  std::uint16_t format_version{1};
  std::uint64_t base_cluster_epoch{1};
  std::uint64_t current_cluster_epoch{1};
  std::vector<RecoveryRecord> committed;

  friend bool operator==(const RecoveryImage&, const RecoveryImage&) =
      default;
};

class DurabilityCoordinator {
 public:
  DurabilityCoordinator() noexcept;
  ~DurabilityCoordinator();
  DurabilityCoordinator(DurabilityCoordinator&&) noexcept;
  DurabilityCoordinator& operator=(DurabilityCoordinator&&) noexcept;
  DurabilityCoordinator(const DurabilityCoordinator&) = delete;
  DurabilityCoordinator& operator=(const DurabilityCoordinator&) = delete;

  [[nodiscard]] static Result<DurabilityCoordinator> create(
      mutation::IntegrityProvider& integrity,
      mutation::MutationConfig config = {});

  // Replays only whole committed records, verifies their generation/root and
  // boundary result, then advances the cluster epoch to fence pre-crash writers.
  [[nodiscard]] static Result<DurabilityCoordinator> restart(
      mutation::IntegrityProvider& integrity, mutation::MutationConfig config,
      const RecoveryImage& image, std::uint64_t new_cluster_epoch);

  [[nodiscard]] core::Result<core::WriteAuthority> acquire_write(
      std::uint64_t inode);

  // stage() is the internal half of write processing. O_SYNC/O_DSYNC callers
  // must not acknowledge the write until complete() succeeds at sync_write or
  // dsync_write respectively.
  [[nodiscard]] Result<PreparedPublication> stage(
      mutation::OperationId operation, mutation::MutationRequest request,
      core::WriteAuthority authority,
      std::span<const std::uint64_t> required_domains,
      Metadata dirty_metadata, OpenMode mode = OpenMode::ordinary);
  [[nodiscard]] Result<PreparedPublication> stage_with_lease(
      mutation::OperationId operation, mutation::MutationRequest request,
      core::WriteAuthority authority,
      std::span<const std::uint64_t> required_domains,
      Metadata dirty_metadata, OpenMode mode, std::uint64_t now_ns,
      std::uint64_t lease_ns);

  [[nodiscard]] Result<bool> abort(mutation::OperationId operation);
  [[nodiscard]] std::size_t evict_expired_pending(std::uint64_t now_ns);

  [[nodiscard]] Result<bool> submit_receipt(GenerationReceipt receipt);

  [[nodiscard]] Result<BoundaryResult> complete(
      mutation::OperationId operation, Boundary boundary,
      ReplyDisposition reply = ReplyDisposition::delivered);

  [[nodiscard]] Result<mutation::MutationView> visible(
      std::uint64_t inode) const;
  [[nodiscard]] core::Result<core::Bytes> read(
      std::uint64_t inode, std::uint64_t logical_offset,
      std::size_t length) const;
  [[nodiscard]] core::Result<core::Bytes> read_generation(
      std::uint64_t inode, std::uint64_t data_generation,
      std::uint64_t logical_offset, std::size_t length) const;
  [[nodiscard]] RecoveryImage recovery_image() const;
  [[nodiscard]] std::uint64_t cluster_epoch() const;

 private:
  struct Impl;
  explicit DurabilityCoordinator(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::file::durability
