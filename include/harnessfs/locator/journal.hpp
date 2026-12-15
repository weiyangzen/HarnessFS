#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <harnessfs/format/formats.hpp>
#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>

namespace harnessfs::locator {

using Byte = format::Byte;
using ObjectId = format::Digest256;
using Uuid = format::Uuid;
using Digest256 = format::Digest256;
using DurableReceipt = format::DurableReceipt;
using DurableReceiptV2 = format::DurableReceiptV2;
using ProofDigest = format::Digest256;
using LocatorEpoch = std::uint64_t;

enum class LocatorErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_argument,
  wrong_pg,
  not_found,
  stale_epoch,
  unsealed_encoding,
  invalid_receipt,
  receipt_mismatch,
  encoding_generation_conflict,
  placement_epoch_conflict,
  epoch_exhausted,
  io_error,
  busy,
  corrupt_checkpoint,
  corrupt_journal,
  unsupported_version,
  resource_limit,
  proof_rejected,
  erased,
};

[[nodiscard]] constexpr std::string_view to_string(
    LocatorErrc error) noexcept {
  switch (error) {
    case LocatorErrc::none: return "none";
    case LocatorErrc::invalid_config: return "invalid_config";
    case LocatorErrc::invalid_argument: return "invalid_argument";
    case LocatorErrc::wrong_pg: return "wrong_pg";
    case LocatorErrc::not_found: return "not_found";
    case LocatorErrc::stale_epoch: return "stale_epoch";
    case LocatorErrc::unsealed_encoding: return "unsealed_encoding";
    case LocatorErrc::invalid_receipt: return "invalid_receipt";
    case LocatorErrc::receipt_mismatch: return "receipt_mismatch";
    case LocatorErrc::encoding_generation_conflict:
      return "encoding_generation_conflict";
    case LocatorErrc::placement_epoch_conflict:
      return "placement_epoch_conflict";
    case LocatorErrc::epoch_exhausted: return "epoch_exhausted";
    case LocatorErrc::io_error: return "io_error";
    case LocatorErrc::busy: return "busy";
    case LocatorErrc::corrupt_checkpoint: return "corrupt_checkpoint";
    case LocatorErrc::corrupt_journal: return "corrupt_journal";
    case LocatorErrc::unsupported_version: return "unsupported_version";
    case LocatorErrc::resource_limit: return "resource_limit";
    case LocatorErrc::proof_rejected: return "proof_rejected";
    case LocatorErrc::erased: return "erased";
  }
  return "unknown";
}

struct LocatorError {
  LocatorErrc code{LocatorErrc::none};
  int system_error{};
  std::uint64_t offset{};

  friend constexpr bool operator==(const LocatorError&,
                                   const LocatorError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(LocatorErrc code, int system_error = 0,
                        std::uint64_t offset = 0) {
    Result result;
    result.error_ = {code, system_error, offset};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const LocatorError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  LocatorError error_{};
};

struct Status {
  LocatorError error{};
  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == LocatorErrc::none;
  }
};

// ObjectKey is the logical identity stored by a file manifest. It deliberately
// contains no codec, node, device, segment, or byte-offset information.
struct ObjectKey {
  ObjectId content_id{};
  std::uint64_t object_generation{};
  std::uint64_t extent_index{0};

  friend constexpr bool operator==(const ObjectKey&, const ObjectKey&) =
      default;
  friend constexpr auto operator<=>(const ObjectKey&, const ObjectKey&) =
      default;
};

struct PhysicalShard {
  Uuid storage_node{};
  Uuid device{};
  std::uint64_t segment_id{};
  std::uint64_t byte_offset{};
  std::uint32_t byte_length{};
  std::uint32_t shard_index{};
  Digest256 payload_digest{};
  std::uint64_t seal_sequence{};

  friend constexpr bool operator==(const PhysicalShard&,
                                   const PhysicalShard&) = default;
};

// A seal attests that the immutable segment bytes and their checksum have
// reached the target's durability boundary. All k+m seals are required.
struct ShardSeal {
  PhysicalShard location{};
  DurableReceipt receipt{};
  std::optional<DurableReceiptV2> receipt_v2{};

  friend constexpr bool operator==(const ShardSeal&, const ShardSeal&) =
      default;
};

struct EncodingCandidate {
  ObjectKey object{};
  Uuid cluster_uuid{};
  std::uint64_t layout_epoch{};
  std::uint64_t extent_index{};
  std::uint64_t encoding_generation{};
  std::uint32_t data_shards{};
  std::uint32_t parity_shards{};
  std::vector<ShardSeal> shards;
};

// SealedEncoding has no public unchecked constructor. A journal CAS therefore
// cannot publish staging bytes or an under-protected physical generation.
class SealedEncoding {
 public:
  [[nodiscard]] static Result<SealedEncoding> seal(
      const EncodingCandidate& candidate);
  [[nodiscard]] static Result<SealedEncoding> seal(
      const EncodingCandidate& candidate,
      const platform::ports::CapabilityAuthPort* auth);

  [[nodiscard]] const ObjectKey& object() const noexcept { return object_; }
  [[nodiscard]] const Uuid& cluster_uuid() const noexcept {
    return cluster_uuid_;
  }
  [[nodiscard]] std::uint64_t layout_epoch() const noexcept {
    return layout_epoch_;
  }
  [[nodiscard]] std::uint64_t extent_index() const noexcept {
    return extent_index_;
  }
  [[nodiscard]] std::uint64_t generation() const noexcept {
    return generation_;
  }
  [[nodiscard]] std::uint32_t data_shards() const noexcept {
    return data_shards_;
  }
  [[nodiscard]] std::uint32_t parity_shards() const noexcept {
    return parity_shards_;
  }
  [[nodiscard]] std::span<const PhysicalShard> shards() const noexcept {
    return shards_;
  }
  [[nodiscard]] std::span<const DurableReceiptV2> receipts() const noexcept {
    return receipts_;
  }

  friend bool operator==(const SealedEncoding&, const SealedEncoding&) =
      default;

 private:
  SealedEncoding(ObjectKey object, Uuid cluster_uuid,
                 std::uint64_t layout_epoch, std::uint64_t extent_index,
                 std::uint64_t generation, std::uint32_t data_shards,
                 std::uint32_t parity_shards,
                 std::vector<PhysicalShard> shards,
                 std::vector<DurableReceiptV2> receipts);

  ObjectKey object_{};
  Uuid cluster_uuid_{};
  std::uint64_t layout_epoch_{};
  std::uint64_t extent_index_{};
  std::uint64_t generation_{};
  std::uint32_t data_shards_{};
  std::uint32_t parity_shards_{};
  std::vector<PhysicalShard> shards_;
  std::vector<DurableReceiptV2> receipts_;
};

struct LocatorVersion {
  ObjectKey key;
  LocatorEpoch epoch{};
  SealedEncoding encoding;
};

// A pin keeps its exact physical version alive even after a successful CAS.
// It is cheap to copy and is independent of later journal checkpoints.
class PinnedLocator {
 public:
  PinnedLocator(const PinnedLocator&) noexcept = default;
  PinnedLocator& operator=(const PinnedLocator&) noexcept = default;
  PinnedLocator(PinnedLocator&&) noexcept = default;
  PinnedLocator& operator=(PinnedLocator&&) noexcept = default;

  [[nodiscard]] const ObjectKey& key() const noexcept;
  [[nodiscard]] LocatorEpoch epoch() const noexcept;
  [[nodiscard]] const SealedEncoding& encoding() const noexcept;

 private:
  explicit PinnedLocator(std::shared_ptr<const LocatorVersion> version) noexcept;
  std::shared_ptr<const LocatorVersion> version_;
  friend class PgLocatorJournal;
};

struct RetiredLocator {
  ObjectKey key;
  LocatorEpoch epoch{};
  SealedEncoding encoding;
};

struct JournalLimits {
  std::size_t maximum_objects{4'000'000};
  std::size_t maximum_shards_per_encoding{6};
  std::size_t maximum_transaction_bytes{4U * 1024U * 1024U};
  std::size_t maximum_checkpoint_bytes{512U * 1024U * 1024U};
  std::size_t maximum_wal_replay_records{1'000'000};
  std::size_t maximum_wal_replay_bytes{256U * 1024U * 1024U};
  std::size_t maximum_erased_tombstones{1'000'000};
  bool full_sync_barrier{false};
};

struct OpenInfo {
  bool checkpoint_loaded{};
  bool torn_journal_tail_discarded{};
  std::uint64_t journal_records_replayed{};
  std::size_t orphans_swept{};
};

struct EraseAuthorization {
  format::GcProofV2 gc_proof{};
  format::ResolvedVoterConfig old_config{};
  std::optional<format::ResolvedVoterConfig> new_config{};
  std::uint64_t committed_features{format::kCommunityV2FullMask};
  const platform::ports::CapabilityAuthPort* auth{nullptr};
  const platform::ports::QuorumProver* prover{nullptr};
  std::optional<platform::ports::AuthorityScope> scope{};
  std::optional<platform::ports::QuorumProof> quorum_proof{};
  std::uint64_t now_boottime_ns{};
};

// One instance owns one PG's single-writer journal backed by hfs_wal and
// CheckpointStore. Publication reaches durable sync before the in-memory
// pointer changes. Checkpoint publication is atomic, followed by WAL reset.
class PgLocatorJournal {
 public:
  PgLocatorJournal() noexcept;
  ~PgLocatorJournal();
  PgLocatorJournal(PgLocatorJournal&&) noexcept;
  PgLocatorJournal& operator=(PgLocatorJournal&&) noexcept;
  PgLocatorJournal(const PgLocatorJournal&) = delete;
  PgLocatorJournal& operator=(const PgLocatorJournal&) = delete;

  [[nodiscard]] static Result<PgLocatorJournal> open(
      const std::filesystem::path& state_directory, std::uint32_t pg_id,
      std::uint32_t pg_count, JournalLimits limits = {},
      const platform::ports::CapabilityAuthPort* auth = nullptr);

  // pg_for is stable across hosts. A zero pg_count returns zero and is invalid
  // for open; callers can calculate routing before opening a local PG.
  [[nodiscard]] static std::uint32_t pg_for(
      const ObjectKey& key, std::uint32_t pg_count) noexcept;

  // expected_epoch=0 creates an absent locator at epoch 1. Otherwise the exact
  // current epoch must match. The new physical encoding generation must also
  // increase, preventing ABA even if a stale writer retained old locations.
  [[nodiscard]] Result<LocatorEpoch> compare_exchange(
      const ObjectKey& key, LocatorEpoch expected_epoch,
      const SealedEncoding& replacement);

  // Convenience operation: validate/seal every shard, then execute the same
  // durable CAS. A failed seal cannot append to the journal.
  [[nodiscard]] Result<LocatorEpoch> relocate(
      const ObjectKey& key, LocatorEpoch expected_epoch,
      const EncodingCandidate& replacement);

  // Proof-gated GC erasure: verifies GcProofV2, QuorumCertV21, and optional
  // QuorumProver barrier before appending tombstone to WAL and retiring old
  // version. PinnedLocator handles survive until dropped.
  [[nodiscard]] Result<LocatorEpoch> erase(
      const ObjectKey& key, const ProofDigest& proof_digest,
      const EraseAuthorization& authorization);
  [[nodiscard]] Status erase(const ObjectKey& key,
                             const ProofDigest& proof_digest);

  [[nodiscard]] Result<PinnedLocator> pin(const ObjectKey& key) const;

  // Returns only versions for which every PinnedLocator has been released.
  // The caller may then delete their immutable physical shards.
  [[nodiscard]] std::vector<RetiredLocator> collect_retired();

  [[nodiscard]] std::vector<ObjectKey> keys_for_segment(
      std::uint64_t segment_id) const;
  [[nodiscard]] bool has_segment_bindings(
      std::uint64_t segment_id) const noexcept;

  [[nodiscard]] Status checkpoint();
  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::uint64_t journal_sequence() const noexcept;
  [[nodiscard]] std::uint32_t pg_id() const noexcept;
  [[nodiscard]] std::uint32_t pg_count() const noexcept;
  [[nodiscard]] const OpenInfo& open_info() const noexcept;
  [[nodiscard]] const std::filesystem::path& state_directory() const noexcept;

 private:
  struct Impl;
  explicit PgLocatorJournal(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::locator
