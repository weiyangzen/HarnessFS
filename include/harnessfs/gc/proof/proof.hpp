#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace harnessfs::gc::proof {

using Digest256 = std::array<std::uint8_t, 32>;
using Uuid = std::array<std::uint8_t, 16>;
using IntentId = Digest256;

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  busy,
  no_intent,
  intent_conflict,
  incomplete_proof,
  stale_proof,
  quorum_rejected,
  stale_authorization,
  receipt_mismatch,
  corrupt_state,
  unsupported_version,
  io_error,
  injected_crash,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::busy: return "busy";
    case Errc::no_intent: return "no_intent";
    case Errc::intent_conflict: return "intent_conflict";
    case Errc::incomplete_proof: return "incomplete_proof";
    case Errc::stale_proof: return "stale_proof";
    case Errc::quorum_rejected: return "quorum_rejected";
    case Errc::stale_authorization: return "stale_authorization";
    case Errc::receipt_mismatch: return "receipt_mismatch";
    case Errc::corrupt_state: return "corrupt_state";
    case Errc::unsupported_version: return "unsupported_version";
    case Errc::io_error: return "io_error";
    case Errc::injected_crash: return "injected_crash";
  }
  return "unknown";
}

struct Error {
  Errc code{Errc::none};
  int system_error{};
  std::uint64_t detail{};

  friend constexpr bool operator==(const Error&, const Error&) = default;
};

struct Status {
  Error error{};

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return error.code == Errc::none;
  }
  [[nodiscard]] static constexpr Status success() noexcept { return {}; }
  [[nodiscard]] static constexpr Status failure(
      Errc code, int system_error = 0, std::uint64_t detail = 0) noexcept {
    return {{code, system_error, detail}};
  }
};

template <class T>
class Result {
 public:
  [[nodiscard]] static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  [[nodiscard]] static Result failure(
      Errc code, int system_error = 0, std::uint64_t detail = 0) {
    Result result;
    result.error_ = {code, system_error, detail};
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

struct ObjectGeneration {
  Digest256 content_id{};
  std::uint64_t generation{};

  friend constexpr bool operator==(const ObjectGeneration&,
                                   const ObjectGeneration&) = default;
};

// This record is valid only after the metadata transaction that removed the
// last known namespace reference committed. It is immutable thereafter.
struct Tombstone {
  ObjectGeneration target;
  std::uint64_t tombstone_sequence{};
  std::uint64_t not_before_sequence{};
  std::uint64_t cluster_epoch{};

  friend constexpr bool operator==(const Tombstone&,
                                   const Tombstone&) = default;
};

struct ReferenceFence {
  std::uint64_t checked_at_sequence{};
  std::uint64_t references{};

  friend constexpr bool operator==(const ReferenceFence&,
                                   const ReferenceFence&) = default;
};

// All five catalogs are frozen at exactly frozen_sequence. A proof assembled
// from scans at different namespace versions is rejected even when every scan
// separately reports zero. reader_epoch is captured with the freeze and the
// grace service must have drained through it.
struct ReachabilityProof {
  ObjectGeneration target;
  std::uint64_t tombstone_sequence{};
  std::uint64_t cluster_epoch{};
  std::uint64_t membership_epoch{};
  std::uint64_t metadata_term{};
  std::uint64_t frozen_sequence{};
  std::uint64_t reader_epoch{};
  std::uint64_t grace_drained_epoch{};
  ReferenceFence snapshots;
  ReferenceFence open_pins;
  ReferenceFence directory_versions;
  ReferenceFence manifests;
  ReferenceFence locators;
  Digest256 frozen_state_digest{};

  friend constexpr bool operator==(const ReachabilityProof&,
                                   const ReachabilityProof&) = default;
};

struct QuorumAuthorization {
  IntentId intent_id{};
  Digest256 proof_digest{};
  std::uint64_t cluster_epoch{};
  std::uint64_t membership_epoch{};
  std::uint64_t metadata_term{};
  std::uint64_t commit_sequence{};
  std::uint64_t voter_bitmap{};
  std::uint8_t voter_count{};
  std::uint8_t configuration_voters{};
  std::uint8_t quorum_size{};
  Digest256 configuration_digest{};

  friend constexpr bool operator==(const QuorumAuthorization&,
                                   const QuorumAuthorization&) = default;
};

enum class ReceiptOutcome : std::uint8_t {
  deleted = 1,
  already_deleted = 2,
};

struct DeletionReceipt {
  IntentId intent_id{};
  ObjectGeneration target;
  Digest256 authorization_digest{};
  Uuid storage_node{};
  std::uint64_t receipt_sequence{};
  ReceiptOutcome outcome{ReceiptOutcome::deleted};

  friend constexpr bool operator==(const DeletionReceipt&,
                                   const DeletionReceipt&) = default;
};

enum class IntentPhase : std::uint8_t {
  prepared = 1,
  authorized = 2,
  complete = 3,
};

struct IntentRecord {
  IntentPhase phase{IntentPhase::prepared};
  IntentId intent_id{};
  Tombstone tombstone;
  ReachabilityProof proof;
  QuorumAuthorization authorization;
  DeletionReceipt receipt;

  friend constexpr bool operator==(const IntentRecord&,
                                   const IntentRecord&) = default;
};

[[nodiscard]] Digest256 fingerprint(const ReachabilityProof& proof) noexcept;
[[nodiscard]] Digest256 fingerprint(
    const QuorumAuthorization& authorization) noexcept;
[[nodiscard]] Errc validate(const Tombstone& tombstone,
                            const ReachabilityProof& proof) noexcept;
[[nodiscard]] Errc validate(
    const IntentId& intent_id, const ReachabilityProof& proof,
    const QuorumAuthorization& authorization) noexcept;
[[nodiscard]] Result<IntentRecord> decode_legacy_hfs_gcp_v1_record(
    std::span<const std::uint8_t> bytes);

class MetadataQuorum {
 public:
  virtual ~MetadataQuorum() = default;

  // The implementation must take one consistent metadata snapshot covering
  // every ReferenceFence and the reader epoch.
  [[nodiscard]] virtual Result<ReachabilityProof> freeze(
      const Tombstone& tombstone) = 0;

  // Success means the delete intent is committed by the named configuration,
  // not merely accepted by the current leader.
  [[nodiscard]] virtual Result<QuorumAuthorization> commit(
      const IntentId& intent_id, const ReachabilityProof& proof) = 0;

  // Storage targets perform the equivalent current-quorum query immediately
  // before erasure. Term changes may retain a committed intent; an epoch or
  // membership change must revalidate reachability in the current state.
  [[nodiscard]] virtual Result<bool> confirm_current(
      const Tombstone& tombstone, const ReachabilityProof& proof,
      const QuorumAuthorization& authorization) = 0;
};

struct DeleteCommand {
  Tombstone tombstone;
  Digest256 proof_digest{};
  QuorumAuthorization authorization;
};

class DeletionTarget {
 public:
  virtual ~DeletionTarget() = default;

  // The target durably binds intent_id to target. Repeating an applied command
  // returns already_deleted with the original receipt sequence and never
  // performs a second physical deletion.
  [[nodiscard]] virtual Result<DeletionReceipt> erase_once(
      const DeleteCommand& command) = 0;
};

class FileIntentJournal {
 public:
  FileIntentJournal() noexcept;
  ~FileIntentJournal();
  FileIntentJournal(FileIntentJournal&&) noexcept;
  FileIntentJournal& operator=(FileIntentJournal&&) noexcept;
  FileIntentJournal(const FileIntentJournal&) = delete;
  FileIntentJournal& operator=(const FileIntentJournal&) = delete;

  [[nodiscard]] static Result<FileIntentJournal> open(
      const std::filesystem::path& state_directory);
  [[nodiscard]] Result<std::optional<IntentRecord>> load(
      const IntentId& intent_id) const;
  [[nodiscard]] Status store(const IntentRecord& record);
  [[nodiscard]] std::filesystem::path state_path(
      const IntentId& intent_id) const;

 private:
  struct Impl;
  explicit FileIntentJournal(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

enum class CutPoint : std::uint8_t {
  intent_durable = 1,
  proof_frozen,
  authorization_durable,
  before_delete,
  target_deleted,
  receipt_durable,
};

using FaultHook = std::function<bool(CutPoint)>;

struct GcReport {
  IntentId intent_id{};
  IntentPhase phase{IntentPhase::prepared};
  bool resumed{};
  bool reclaimed{};
  DeletionReceipt receipt;
};

class Coordinator {
 public:
  Coordinator(FileIntentJournal& journal, MetadataQuorum& metadata,
              DeletionTarget& target) noexcept;

  [[nodiscard]] Result<GcReport> start(
      const IntentId& intent_id, const Tombstone& tombstone,
      FaultHook fault_hook = {});
  [[nodiscard]] Result<GcReport> resume(
      const IntentId& intent_id, FaultHook fault_hook = {});

 private:
  [[nodiscard]] Result<GcReport> drive(
      IntentRecord record, bool resumed, FaultHook& fault_hook);

  FileIntentJournal* journal_;
  MetadataQuorum* metadata_;
  DeletionTarget* target_;
};

}  // namespace harnessfs::gc::proof
