#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>
#include <harnessfs/platform/ports/ports.hpp>
#include <harnessfs/platform/wal/wal.hpp>
#include <harnessfs/raft/checkpoint/checkpoint.hpp>
#include <harnessfs/raft/core/core.hpp>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::restore::quorum_salvage {

using Byte = platform::crypto::Byte;
using Bytes = format::Bytes;
using Digest256 = platform::crypto::Digest256;
using Uuid = format::Uuid;
using Signature512 = format::Signature512;
using Ed25519PublicKey = platform::crypto::Ed25519PublicKey;
using InodeId = platform::cluster::InodeId;

enum class Errc : std::uint8_t {
  none = 0, invalid_argument, untrusted_operator, invalid_attestation_signature,
  invalid_commit_signature, wrong_cluster, epoch_mismatch, voter_mismatch,
  incomplete_voter_fencing, expired_attestation, replayed_attestation,
  epoch_exhausted, key_reuse, corrupt_checkpoint, untrusted_checkpoint_signature,
  corrupt_raft_tail, storage_io, read_only_recovery, epoch_fenced, untrusted_ca,
  stale_credential, plan_digest_mismatch, unacknowledged_degradation,
  unacknowledged_unreadable, data_unreadable, not_found, invalid_state, conflict,
};

[[nodiscard]] constexpr std::string_view to_string(Errc code) noexcept {
  switch (code) {
    case Errc::none: return "none"; case Errc::invalid_argument: return "invalid_argument";
    case Errc::untrusted_operator: return "untrusted_operator";
    case Errc::invalid_attestation_signature: return "invalid_attestation_signature";
    case Errc::invalid_commit_signature: return "invalid_commit_signature";
    case Errc::wrong_cluster: return "wrong_cluster"; case Errc::epoch_mismatch: return "epoch_mismatch";
    case Errc::voter_mismatch: return "voter_mismatch";
    case Errc::incomplete_voter_fencing: return "incomplete_voter_fencing";
    case Errc::expired_attestation: return "expired_attestation";
    case Errc::replayed_attestation: return "replayed_attestation";
    case Errc::epoch_exhausted: return "epoch_exhausted"; case Errc::key_reuse: return "key_reuse";
    case Errc::corrupt_checkpoint: return "corrupt_checkpoint";
    case Errc::untrusted_checkpoint_signature: return "untrusted_checkpoint_signature";
    case Errc::corrupt_raft_tail: return "corrupt_raft_tail"; case Errc::storage_io: return "storage_io";
    case Errc::read_only_recovery: return "read_only_recovery"; case Errc::epoch_fenced: return "epoch_fenced";
    case Errc::untrusted_ca: return "untrusted_ca"; case Errc::stale_credential: return "stale_credential";
    case Errc::plan_digest_mismatch: return "plan_digest_mismatch";
    case Errc::unacknowledged_degradation: return "unacknowledged_degradation";
    case Errc::unacknowledged_unreadable: return "unacknowledged_unreadable";
    case Errc::data_unreadable: return "data_unreadable"; case Errc::not_found: return "not_found";
    case Errc::invalid_state: return "invalid_state"; case Errc::conflict: return "conflict";
  }
  return "unknown";
}

[[nodiscard]] constexpr int to_errno(Errc code) noexcept {
  switch (code) {
    case Errc::none: return 0;
    case Errc::invalid_argument: case Errc::voter_mismatch: case Errc::invalid_state: return EINVAL;
    case Errc::untrusted_operator: case Errc::invalid_attestation_signature:
    case Errc::invalid_commit_signature: case Errc::untrusted_checkpoint_signature:
    case Errc::untrusted_ca: return EACCES;
    case Errc::wrong_cluster: case Errc::epoch_mismatch: case Errc::epoch_fenced:
    case Errc::stale_credential: case Errc::plan_digest_mismatch: return ESTALE;
    case Errc::incomplete_voter_fencing: case Errc::unacknowledged_degradation:
    case Errc::unacknowledged_unreadable: return EPERM;
    case Errc::expired_attestation: return ETIMEDOUT;
    case Errc::replayed_attestation: case Errc::key_reuse: return EEXIST;
    case Errc::epoch_exhausted: return EOVERFLOW;
    case Errc::read_only_recovery: return EROFS;
    case Errc::not_found: return ENOENT;
    case Errc::conflict: return EAGAIN;
    case Errc::corrupt_checkpoint: case Errc::corrupt_raft_tail:
    case Errc::storage_io: case Errc::data_unreadable: return EIO;
  }
  return EIO;
}

struct Error {
  Errc code{Errc::none}; int sys_errno{0}; std::string detail{};
  friend bool operator==(const Error&, const Error&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) { Result r; r.value_.emplace(std::move(value)); return r; }
  static Result failure(Errc code, std::string detail = {}) {
    Result r; r.error_ = {code, to_errno(code), std::move(detail)}; return r;
  }
  [[nodiscard]] explicit operator bool() const noexcept { return value_.has_value(); }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }
 private:
  std::optional<T> value_; Error error_{};
};

enum class SalvageMode : std::uint8_t { force_new_cluster = 1, recover_quorum = 2 };
enum class MountRecoveryMode : std::uint8_t {
  uninitialized = 0, mount_ro_recovery = 1, mount_rw_active = 2, fenced = 3,
};
[[nodiscard]] constexpr std::string_view to_string(MountRecoveryMode mode) noexcept {
  switch (mode) {
    case MountRecoveryMode::uninitialized: return "UNINITIALIZED";
    case MountRecoveryMode::mount_ro_recovery: return "MOUNT_RO_RECOVERY";
    case MountRecoveryMode::mount_rw_active: return "MOUNT_RW_ACTIVE";
    case MountRecoveryMode::fenced: return "FENCED";
  }
  return "UNKNOWN";
}

enum class VoterFenceMethod : std::uint8_t {
  ipmi_power_off = 1, pdu_outlet_off = 2, physical_destroy = 3,
  hypervisor_vm_terminated = 4, nvme_reservation_preempted = 5,
};
enum class PathHealth : std::uint8_t { healthy = 0, degraded = 1, unreadable = 2 };
[[nodiscard]] constexpr std::string_view to_string(PathHealth h) noexcept {
  switch (h) {
    case PathHealth::healthy: return "healthy";
    case PathHealth::degraded: return "degraded";
    case PathHealth::unreadable: return "unreadable";
  }
  return "unknown";
}

enum class SalvageMutationKind : std::uint8_t {
  namespace_create = 1, namespace_unlink = 2, namespace_rename = 3,
  setattr = 4, data_write = 5, truncate = 6, snapshot_create = 7,
};

struct FencedVoterProof {
  std::uint64_t voter_node_id{}; Uuid voter_node_uuid{};
  VoterFenceMethod fence_method{VoterFenceMethod::ipmi_power_off};
  std::uint64_t fenced_at_unix_seconds{}; Digest256 hardware_evidence_digest{};
  friend bool operator==(const FencedVoterProof&, const FencedVoterProof&) = default;
};

struct OperatorFenceAttestation {
  SalvageMode mode{SalvageMode::recover_quorum};
  Uuid old_cluster_id{}; std::uint64_t old_config_epoch{};
  std::uint64_t surviving_voter_node_id{}; Uuid surviving_voter_node_uuid{};
  std::vector<FencedVoterProof> fenced_voters{};
  std::uint64_t issued_at_unix_seconds{}, expires_at_unix_seconds{};
  std::array<Byte, 16> nonce{}; std::string operator_id{};
  std::uint64_t operator_key_epoch{1}; Signature512 ed25519_signature{};
  friend bool operator==(const OperatorFenceAttestation&, const OperatorFenceAttestation&) = default;
};

struct OperatorRecoveryCommit {
  Uuid salvaged_cluster_id{}; std::uint64_t salvaged_config_epoch{};
  Digest256 expected_plan_digest{};
  std::size_t acknowledged_degraded_paths{}, acknowledged_unreadable_paths{};
  bool allow_degraded_commit{false}, allow_unreadable_data_loss_commit{false};
  std::uint64_t committed_at_unix_seconds{}; std::array<Byte, 16> nonce{};
  std::string operator_id{}; std::uint64_t operator_key_epoch{1};
  Signature512 ed25519_signature{};
  friend bool operator==(const OperatorRecoveryCommit&, const OperatorRecoveryCommit&) = default;
};

[[nodiscard]] Result<Digest256> attestation_signing_digest(const OperatorFenceAttestation&) noexcept;
[[nodiscard]] Result<Digest256> recovery_commit_signing_digest(const OperatorRecoveryCommit&) noexcept;

class Ed25519OperatorSigner final {
 public:
  [[nodiscard]] static Result<Ed25519OperatorSigner> from_seed(
      std::string operator_id, std::span<const Byte, 32> seed, std::uint64_t key_epoch = 1);
  [[nodiscard]] std::string_view operator_id() const noexcept { return operator_id_; }
  [[nodiscard]] std::uint64_t key_epoch() const noexcept { return key_epoch_; }
  [[nodiscard]] const Ed25519PublicKey& public_key() const noexcept { return pub_; }
  [[nodiscard]] Result<OperatorFenceAttestation> sign_attestation(OperatorFenceAttestation) const;
  [[nodiscard]] Result<OperatorRecoveryCommit> sign_recovery_commit(OperatorRecoveryCommit) const;
 private:
  std::string operator_id_; std::uint64_t key_epoch_{1};
  Ed25519PublicKey pub_{}; platform::crypto::FixedSecret<32> seed_{};
};

class OperatorTrustStore final {
 public:
  OperatorTrustStore() = default;
  void add_operator_key(std::string operator_id, std::uint64_t key_epoch, const Ed25519PublicKey& pk);
  [[nodiscard]] bool has_operator_key(std::string_view operator_id, std::uint64_t key_epoch) const noexcept;
  [[nodiscard]] bool verify_attestation(const OperatorFenceAttestation&) const noexcept;
  [[nodiscard]] bool verify_recovery_commit(const OperatorRecoveryCommit&) const noexcept;
 private:
  std::map<std::pair<std::string, std::uint64_t>, Ed25519PublicKey> keys_;
};

struct SalvageInodeRecord {
  InodeId ino{}; std::uint64_t inode_gen{1}, data_gen{1}, size_bytes{};
  std::uint32_t mode{0100644}; std::optional<Digest256> manifest_root{};
  std::string canonical_path{};
  friend bool operator==(const SalvageInodeRecord&, const SalvageInodeRecord&) = default;
};

[[nodiscard]] Bytes encode_salvage_namespace_state(
    const Uuid& cluster_id, std::uint64_t namespace_seq, std::span<const SalvageInodeRecord> inodes);
[[nodiscard]] Result<std::vector<SalvageInodeRecord>> decode_salvage_namespace_state(
    std::span<const Byte> bytes, const Uuid* expected_cluster = nullptr);
[[nodiscard]] Bytes encode_salvage_tail_upsert(const SalvageInodeRecord& inode);
[[nodiscard]] Bytes encode_salvage_tail_unlink(std::string_view canonical_path);

struct SignedRaftCheckpointEnvelope {
  Uuid cluster_id{}; raft::checkpoint::Checkpoint checkpoint{};
  std::uint64_t signer_voter_id{}, signer_key_epoch{1}; Signature512 ed25519_signature{};
  [[nodiscard]] static Result<SignedRaftCheckpointEnvelope> sign(
      const Uuid& cluster_id, raft::checkpoint::Checkpoint checkpoint,
      std::uint64_t signer_voter_id, std::uint64_t signer_key_epoch,
      std::span<const Byte, 32> voter_seed);
  [[nodiscard]] bool verify(const Uuid& expected_cluster_id, const Ed25519PublicKey& pk) const noexcept;
  [[nodiscard]] Bytes encode() const;
  [[nodiscard]] static Result<SignedRaftCheckpointEnvelope> decode(std::span<const Byte> bytes);
};

struct ReachableStorageTarget {
  Uuid node_uuid{}, device_uuid{};
  const platform::ports::StorageTargetPort* target{nullptr};
};
struct ExpectedShardPlacement {
  std::uint8_t shard_index{}; Uuid node_uuid{}, device_uuid{};
  friend bool operator==(const ExpectedShardPlacement&, const ExpectedShardPlacement&) = default;
};
struct ExpectedExtentLayout {
  Digest256 content_id{}; std::uint64_t object_generation{1}, extent_index{};
  std::uint8_t k{1}, m{1}; format::Codec codec{format::Codec::rep2};
  std::vector<ExpectedShardPlacement> placements{};
};

struct SurvivingNodeContext {
  Uuid old_cluster_id{}; std::uint64_t old_config_epoch{};
  std::uint64_t surviving_voter_node_id{}; Uuid surviving_voter_node_uuid{};
  std::vector<std::uint64_t> old_voter_ids{};
  std::map<std::uint64_t, Ed25519PublicKey> old_voter_pubkeys{};
  Ed25519PublicKey old_ca_public_key{}, old_capability_issuer_public_key{};
  std::map<Uuid, Ed25519PublicKey> old_node_receipt_pubkeys{};
  std::filesystem::path state_directory{}, raft_state_directory{};
  std::vector<SignedRaftCheckpointEnvelope> checkpoint_candidates{};
  bool require_signed_checkpoint{true};
  std::vector<ReachableStorageTarget> reachable_targets{};
  std::map<Digest256, format::ManifestBlockV2> manifest_blocks{};
  const platform::ports::ManifestReader* manifest_reader{nullptr};
  std::vector<ExpectedExtentLayout> expected_layouts{};
  const platform::ports::ErasureCodecPort* erasure_codec{nullptr};
};

struct MissingShardCoordinate {
  Digest256 content_id{}; std::uint64_t object_generation{}, extent_index{};
  std::uint64_t logical_offset{}, logical_length{}; std::uint8_t shard_index{};
  Uuid expected_node_uuid{}, expected_device_uuid{};
  friend bool operator==(const MissingShardCoordinate&, const MissingShardCoordinate&) = default;
};

struct ExtentSalvageStatus {
  Digest256 content_id{}; std::uint64_t object_generation{}, extent_index{};
  std::uint64_t logical_offset{}, logical_length{};
  std::uint8_t k{}, m{}, surviving_shards{}, surviving_data_shards{};
  bool parity_reconstructed{false}; PathHealth health{PathHealth::healthy};
  std::vector<MissingShardCoordinate> missing_shards{};
  friend bool operator==(const ExtentSalvageStatus&, const ExtentSalvageStatus&) = default;
};

struct PathSalvageEntry {
  InodeId ino{}; std::string canonical_path{}; std::uint64_t size_bytes{};
  std::optional<Digest256> manifest_root{}; PathHealth health{PathHealth::healthy};
  bool full_stripe_present{true}, parity_reconstructed{false};
  std::size_t total_extents{}, healthy_extents{}, degraded_extents{}, unreadable_extents{};
  std::vector<ExtentSalvageStatus> extents{};
  std::vector<MissingShardCoordinate> missing_shards{};
  friend bool operator==(const PathSalvageEntry&, const PathSalvageEntry&) = default;
};

struct SalvageInventoryReport {
  SalvageMode mode{SalvageMode::recover_quorum};
  Uuid old_cluster_id{}; std::uint64_t old_config_epoch{};
  Uuid new_cluster_id{}; std::uint64_t new_config_epoch{}, surviving_voter_node_id{};
  std::uint64_t recovered_checkpoint_index{}, recovered_checkpoint_term{};
  std::uint64_t recovered_commit_index{}, recovered_term{};
  std::size_t applied_tail_entries{}, healthy_count{}, degraded_count{}, unreadable_count{};
  std::vector<PathSalvageEntry> entries{}; Digest256 plan_digest{};
  friend bool operator==(const SalvageInventoryReport&, const SalvageInventoryReport&) = default;
};

struct RotatedClusterCredentials {
  Uuid cluster_id{}, origin_cluster_id{};
  std::uint64_t config_epoch{}, fenced_through_epoch{}, single_voter_node_id{};
  Uuid single_voter_node_uuid{};
  Ed25519PublicKey ca_root_public_key{}; Digest256 ca_fingerprint{};
  Ed25519PublicKey consensus_voter_public_key{}; Digest256 consensus_voter_key_id{};
  Ed25519PublicKey capability_issuer_public_key{}; Digest256 capability_issuer_key_id{};
  Ed25519PublicKey write_receipt_public_key{}; Digest256 write_receipt_key_id{};
  friend bool operator==(const RotatedClusterCredentials&, const RotatedClusterCredentials&) = default;
};

struct SignedCapabilityTokenV2 {
  platform::ports::CapabilityGrant grant{}; Signature512 ed25519_signature{};
  friend bool operator==(const SignedCapabilityTokenV2&, const SignedCapabilityTokenV2&) = default;
};

[[nodiscard]] Digest256 capability_grant_signing_digest(const platform::ports::CapabilityGrant&) noexcept;
[[nodiscard]] Result<SignedCapabilityTokenV2> sign_capability_token_v2(
    platform::ports::CapabilityGrant grant, std::span<const Byte, 32> issuer_seed);

struct ClientLeaseClaim { Uuid cluster_id{}; std::uint64_t config_epoch{}; Uuid client_id{}; std::uint64_t lease_id{}, lease_deadline_boottime_ns{}; };
struct QuotaReservationClaim { Uuid cluster_id{}; std::uint64_t config_epoch{}; Uuid device_uuid{}; std::uint64_t hold_id{}, reserved_bytes{}; };
struct SessionFenceClaim { Uuid cluster_id{}; std::uint64_t session_epoch{}; Uuid session_id{}; Ed25519PublicKey peer_ca_public_key{}; };
struct InboundRaftRpcClaim { Uuid cluster_id{}; std::uint64_t config_epoch{}, sender_voter_id{}, term{}; std::uint16_t rpc_opcode{}; Ed25519PublicKey peer_ca_public_key{}; };
struct GcDeleteIntentClaim { Uuid cluster_id{}; std::uint64_t config_epoch{}; Digest256 target_content_id{}; std::uint64_t target_generation{}; std::optional<Bytes> encoded_gc_proof_v2{}; };
struct SalvageMutationRequest {
  Uuid cluster_id{}; std::uint64_t config_epoch{}; Digest256 operation_id{};
  SalvageMutationKind kind{SalvageMutationKind::data_write}; std::string target_path{}; Bytes payload{};
};
struct SalvageMutationReceipt { bool applied{false}; std::uint64_t committed_sequence{}, raft_log_index{}; };

class SalvagedCluster final {
 public:
  ~SalvagedCluster();
  SalvagedCluster(SalvagedCluster&&) noexcept;
  SalvagedCluster& operator=(SalvagedCluster&&) noexcept;
  SalvagedCluster(const SalvagedCluster&) = delete;
  SalvagedCluster& operator=(const SalvagedCluster&) = delete;

  [[nodiscard]] static Result<SalvagedCluster> reopen(
      const std::filesystem::path& state_directory,
      std::vector<ReachableStorageTarget> reachable_targets = {},
      const platform::ports::ErasureCodecPort* erasure_codec = nullptr);

  [[nodiscard]] MountRecoveryMode mount_mode() const noexcept;
  [[nodiscard]] const RotatedClusterCredentials& credentials() const noexcept;
  [[nodiscard]] const SalvageInventoryReport& inventory() const noexcept;
  [[nodiscard]] std::uint64_t committed_mutations() const noexcept;

  [[nodiscard]] Result<PathSalvageEntry> stat_salvaged_path(std::string_view canonical_path) const;
  [[nodiscard]] Result<Bytes> read_salvaged_file(std::string_view canonical_path) const;

  [[nodiscard]] Result<bool> authorize_lease(const ClientLeaseClaim&, std::uint64_t now_boottime_ns) const;
  [[nodiscard]] Result<bool> authorize_quota_reservation(const QuotaReservationClaim&) const;
  [[nodiscard]] Result<platform::ports::VerifiedCapabilityView> authorize_capability_token(
      const SignedCapabilityTokenV2&, std::uint64_t now_unix_seconds);
  [[nodiscard]] Result<bool> authorize_session_fence(const SessionFenceClaim&) const;
  [[nodiscard]] Result<platform::cluster::FileHandleClaims> verify_file_handle(
      const platform::cluster::EncodedHandle&) const;
  [[nodiscard]] Result<bool> authorize_raft_rpc(const InboundRaftRpcClaim&) const;
  [[nodiscard]] Result<bool> authorize_raft_wire_frame(
      std::span<const Byte> wire_frame, const Ed25519PublicKey& peer_ca_public_key) const;
  [[nodiscard]] Result<bool> authorize_gc_delete_intent(const GcDeleteIntentClaim&) const;

  [[nodiscard]] Result<SignedCapabilityTokenV2> mint_capability_token(
      platform::ports::CapabilityOperation op, InodeId target_ino,
      const Digest256& target_object_id, std::uint64_t issued_at_s, std::uint64_t expires_at_s) const;
  [[nodiscard]] Result<platform::cluster::EncodedHandle> mint_file_handle(
      InodeId ino, std::uint64_t generation) const;
  [[nodiscard]] Result<format::DurableReceiptV2> sign_write_receipt(
      format::DurableReceiptV2 unsigned_receipt) const;

  [[nodiscard]] Result<SalvageMutationReceipt> apply_mutation(const SalvageMutationRequest&);
  [[nodiscard]] Result<bool> commit_recovery(const OperatorRecoveryCommit&, const OperatorTrustStore&);

 private:
  friend class QuorumSalvageEngine;
  struct Impl;
  explicit SalvagedCluster(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

struct QuorumSalvageRequest {
  OperatorFenceAttestation attestation{}; Digest256 rotation_entropy{};
  std::uint64_t now_unix_seconds{}, requested_epoch_floor{};
};

class QuorumSalvageEngine final {
 public:
  [[nodiscard]] Result<SalvagedCluster> execute(
      const SurvivingNodeContext&, const QuorumSalvageRequest&, const OperatorTrustStore&) const;
  [[nodiscard]] Result<SalvagedCluster> recover_quorum(
      const SurvivingNodeContext&, const QuorumSalvageRequest&, const OperatorTrustStore&) const;
  [[nodiscard]] Result<SalvagedCluster> force_new_cluster(
      const SurvivingNodeContext&, const QuorumSalvageRequest&, const OperatorTrustStore&) const;
};

}  // namespace harnessfs::restore::quorum_salvage
