#pragma once

#include <harnessfs/format/schemas.hpp>
#include <harnessfs/raft/checkpoint/checkpoint.hpp>
#include <harnessfs/raft/membership/membership.hpp>

#include <cstddef>
#include <compare>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::raft::recovery {

using checkpoint::Checkpoint;
using checkpoint::RecoveryImage;
using core::Bytes;
using core::LogEntry;
using core::LogIndex;
using core::NodeId;
using format::Digest256;
using format::Uuid;
using membership::Voter;
using membership::VoterRole;

inline constexpr std::uint32_t kRecoveryManifestVersion = 1;
inline constexpr std::size_t kMaximumTailEntries = 1U << 20U;
inline constexpr std::size_t kMaximumManifestReferences = 1U << 20U;
inline constexpr std::size_t kMaximumShardReferences = 1U << 22U;

enum class CommunityMode : std::uint8_t {
  two_voter_cp = 1,
  two_storage_and_witness,
  three_storage_voters,
};

enum class RecoveryKind : std::uint8_t {
  planned_replacement = 1,
  forced_quorum_recovery,
};

enum class Phase : std::uint8_t {
  restoring_voters = 1,
  reconciling,
  read_only_ready,
  writable,
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  unsupported_version,
  unsupported_mode,
  unsafe_topology,
  quorum_unavailable,
  unsafe_replacement,
  fence_required,
  epoch_mismatch,
  key_reuse,
  corrupt_checkpoint,
  tail_mismatch,
  image_mismatch,
  unexpected_voter,
  unknown_reference,
  digest_mismatch,
  size_limit,
  reconciliation_incomplete,
  read_only,
  stale_authority,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::unsupported_version: return "unsupported_version";
    case Errc::unsupported_mode: return "unsupported_mode";
    case Errc::unsafe_topology: return "unsafe_topology";
    case Errc::quorum_unavailable: return "quorum_unavailable";
    case Errc::unsafe_replacement: return "unsafe_replacement";
    case Errc::fence_required: return "fence_required";
    case Errc::epoch_mismatch: return "epoch_mismatch";
    case Errc::key_reuse: return "key_reuse";
    case Errc::corrupt_checkpoint: return "corrupt_checkpoint";
    case Errc::tail_mismatch: return "tail_mismatch";
    case Errc::image_mismatch: return "image_mismatch";
    case Errc::unexpected_voter: return "unexpected_voter";
    case Errc::unknown_reference: return "unknown_reference";
    case Errc::digest_mismatch: return "digest_mismatch";
    case Errc::size_limit: return "size_limit";
    case Errc::reconciliation_incomplete:
      return "reconciliation_incomplete";
    case Errc::read_only: return "read_only";
    case Errc::stale_authority: return "stale_authority";
  }
  return "unknown";
}

struct Error {
  Errc code{Errc::none};
  NodeId voter{};
  Digest256 reference{};
  std::string detail;
};

struct Status {
  Error error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == Errc::none;
  }
  [[nodiscard]] static Status success() { return {}; }
  [[nodiscard]] static Status failure(Errc code, std::string detail,
                                      NodeId voter = 0,
                                      Digest256 reference = {}) {
    return {{code, voter, reference, std::move(detail)}};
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
  [[nodiscard]] static Result failure(Error error) {
    Result result;
    result.error_ = std::move(error);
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

struct VoterConfiguration {
  CommunityMode mode{CommunityMode::two_voter_cp};
  std::vector<Voter> voters;

  friend bool operator==(const VoterConfiguration&,
                         const VoterConfiguration&) = default;
};

struct EpochState {
  Uuid cluster_uuid{};
  std::uint64_t cluster_epoch{};
  std::uint64_t configuration_epoch{};
  std::uint64_t write_epoch{};
  Digest256 credential_key_id{};
  Digest256 fencing_key_id{};

  friend bool operator==(const EpochState&, const EpochState&) = default;
};

struct FenceProof {
  std::uint64_t cluster_epoch{};
  std::uint64_t configuration_epoch{};
  std::vector<NodeId> fenced_voters;
  Digest256 durable_proof_digest{};
  bool durable{};
};

struct ShardId {
  Digest256 object_id{};
  std::uint64_t generation{};
  std::uint8_t shard_index{};

  friend constexpr bool operator==(const ShardId&, const ShardId&) = default;
  friend constexpr auto operator<=>(const ShardId&, const ShardId&) = default;
};

struct ShardReference {
  ShardId id;
  Digest256 payload_digest{};
  std::uint32_t payload_bytes{};

  friend constexpr bool operator==(const ShardReference&,
                                   const ShardReference&) = default;
};

struct ManifestReference {
  Digest256 root{};
  std::vector<ShardReference> shards;

  friend bool operator==(const ManifestReference&,
                         const ManifestReference&) = default;
};

// This is the immutable, content-bound input to voter recovery. Planned
// replacement uses the old configuration's quorum; forced recovery is legal
// only after quorum is lost and every old voter identity has a durable fence.
struct RecoveryManifest {
  std::uint32_t version{kRecoveryManifestVersion};
  Digest256 operation_id{};
  RecoveryKind kind{RecoveryKind::planned_replacement};
  VoterConfiguration source;
  VoterConfiguration replacement;
  std::vector<NodeId> authorizing_voters;
  FenceProof fence;
  EpochState before;
  EpochState after;
  Checkpoint checkpoint;
  std::vector<LogEntry> raft_tail;
  LogIndex durable_commit{};
  Digest256 metadata_image_digest{};
  std::vector<ManifestReference> referenced_manifests;
  Digest256 manifest_digest{};
};

struct Progress {
  Phase phase{Phase::restoring_voters};
  std::size_t voters_restored{};
  std::size_t voters_required{};
  std::size_t manifests_verified{};
  std::size_t manifests_required{};
  std::size_t shards_verified{};
  std::size_t shards_required{};
  bool writable{};
};

[[nodiscard]] std::size_t voter_count(CommunityMode mode) noexcept;
[[nodiscard]] std::size_t quorum(CommunityMode mode) noexcept;
[[nodiscard]] bool has_quorum(const VoterConfiguration&,
                              std::span<const NodeId>) noexcept;
[[nodiscard]] Digest256 recovery_image_digest(
    const Checkpoint&, std::span<const LogEntry>, LogIndex commit_index);
[[nodiscard]] Digest256 fingerprint(const RecoveryManifest&);
[[nodiscard]] Status validate(const RecoveryManifest&);

// The coordinator exposes no writable transition other than activate(). It
// accepts content only by hashing the supplied bytes against the immutable
// inventory and accepts a voter only when its recovered checkpoint/tail image
// is exactly the one bound into the manifest.
class Coordinator final {
 public:
  [[nodiscard]] static Result<Coordinator> create(RecoveryManifest manifest);

  [[nodiscard]] const RecoveryManifest& manifest() const noexcept;
  [[nodiscard]] Progress progress() const noexcept;
  [[nodiscard]] Status restore_voter(NodeId voter,
                                     const RecoveryImage& image);
  [[nodiscard]] Status verify_manifest(const Digest256& root,
                                       std::span<const std::uint8_t> bytes);
  [[nodiscard]] Status verify_shard(const ShardId& shard,
                                    std::span<const std::uint8_t> bytes);
  [[nodiscard]] Status activate(std::span<const NodeId> ready_voters,
                                const EpochState& authority);
  [[nodiscard]] Status authorize_write(const EpochState& authority) const;

 private:
  explicit Coordinator(RecoveryManifest manifest);
  void update_phase() noexcept;

  RecoveryManifest manifest_;
  Phase phase_{Phase::restoring_voters};
  std::vector<NodeId> required_voters_;
  std::vector<NodeId> restored_voters_;
  std::vector<Digest256> verified_manifests_;
  std::vector<ShardId> verified_shards_;
  std::size_t required_shards_{};
};

}  // namespace harnessfs::raft::recovery
