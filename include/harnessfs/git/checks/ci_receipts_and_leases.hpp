#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/hfgp_v21.hpp>
#include <harnessfs/git/policy/protected_branch_and_approvals.hpp>
#include <harnessfs/git/publication/idempotency_and_refs.hpp>
#include <harnessfs/git/review/sshsig_and_hfev.hpp>
#include <harnessfs/platform/ports/w6/product_layout_store_port.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::checks {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = format::Digest256;
using AuthorityScope = platform::ports::AuthorityScope;
using Ed25519PublicKey = platform::crypto::Ed25519PublicKey;

inline constexpr std::uint16_t kGcSlotCollabAndCiD4 = 4U;
inline constexpr std::string_view kCiReceiptSshSigNamespace =
    "hfs-ci-check-v2.1";

enum class ChecksErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  format_invalid = 2,
  signature_invalid = 3,
  runner_untrusted_or_revoked = 4,
  runner_role_violation = 5,
  authority_scope_mismatch = 6,
  lease_not_found = 7,
  lease_expired = 8,
  lease_already_consumed_or_replayed = 9,
  stale_train_generation = 10,
  receipt_claim_mismatch = 11,
  invalid_artifact_manifest = 12,
  destination_not_allowlisted = 13,
  endpoint_not_found_or_disabled = 14,
  stale_endpoint_config_version = 15,
  outbox_message_not_found = 16,
};

struct ChecksError {
  ChecksErrc code{ChecksErrc::none};
  std::string detail{};

  friend bool operator==(const ChecksError&, const ChecksError&) = default;
};

template <class T>
class ChecksResult {
 public:
  static ChecksResult success(T value) {
    ChecksResult r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static ChecksResult failure(ChecksErrc code, std::string detail = {}) {
    ChecksResult r;
    r.error_ = {code, std::move(detail)};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const ChecksError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  ChecksError error_{};
};

struct CiArtifactEntryV21 {
  Bytes relative_path{};
  Digest256 blob_cid{};
  std::uint64_t logical_bytes{0};
  std::uint8_t executable{0};

  friend bool operator==(const CiArtifactEntryV21&,
                         const CiArtifactEntryV21&) = default;
};

struct CiArtifactManifestV21 {
  Uuid repository_id{};
  Uuid job_id{};
  std::uint32_t attempt{1};
  std::vector<CiArtifactEntryV21> entries{};
  Digest256 manifest_root{};

  friend bool operator==(const CiArtifactManifestV21&,
                         const CiArtifactManifestV21&) = default;
};

[[nodiscard]] ChecksResult<Digest256> compute_ci_artifact_manifest_root_v21(
    const CiArtifactManifestV21& manifest);
[[nodiscard]] ChecksResult<Bytes> encode_ci_artifact_manifest_v21(
    const CiArtifactManifestV21& manifest);
[[nodiscard]] ChecksResult<CiArtifactManifestV21>
decode_ci_artifact_manifest_v21(std::span<const Byte> bytes);

// Tracks HFGP v2.1 D_4 (Collaboration, CI Artifact & Outbox) root inventory
// and emits apply-time dirty-root barriers to Wave6MetadataStateMachinePort.
class HfgpD4ArtifactPinTracker {
 public:
  explicit HfgpD4ArtifactPinTracker(
      platform::ports::w6::Wave6MetadataStateMachinePort* sm =
          nullptr) noexcept;

  [[nodiscard]] ChecksError pin_artifact_manifest(
      const CiArtifactManifestV21& manifest, std::uint64_t raft_seq);
  [[nodiscard]] ChecksError pin_collab_or_outbox_root(
      const Digest256& root_digest, std::uint64_t raft_seq);
  void unpin_collab_or_outbox_root(const Digest256& root_digest);

  [[nodiscard]] bool is_object_pinned_d4(const Digest256& digest) const;
  [[nodiscard]] std::size_t pinned_manifest_count() const;
  [[nodiscard]] Digest256 compute_d4_inventory_merkle_root() const;
  [[nodiscard]] Digest256 compute_hfgp_d4_fence_slot_digest(
      std::uint64_t frozen_seq, std::uint64_t checked_at_seq) const;

 private:
  platform::ports::w6::Wave6MetadataStateMachinePort* sm_{nullptr};
  mutable std::mutex mu_;
  std::map<Digest256, CiArtifactManifestV21> manifests_;
  std::map<Digest256, std::uint32_t> blob_ref_counts_;
  std::set<Digest256> live_roots_;
};

enum class RunnerLeaseState : std::uint8_t {
  active = 1,
  consumed = 2,
  expired_or_revoked = 3,
};

struct RunnerLeaseV21 {
  Uuid lease_id{};
  Uuid cluster_uuid{};
  Uuid repository_id{};
  Digest256 authority_scope{};
  std::uint64_t authority_epoch{0};
  Uuid job_id{};
  std::uint32_t attempt{1};
  Digest256 candidate_commit{};
  Digest256 candidate_tree{};
  Digest256 pipeline_definition_digest{};
  Digest256 policy_root{};
  std::uint64_t train_generation{0};
  Digest256 runner_principal_id{};
  std::uint64_t issued_unix_s{0};
  std::uint64_t expires_unix_s{0};
  RunnerLeaseState state{RunnerLeaseState::active};

  friend bool operator==(const RunnerLeaseV21&,
                         const RunnerLeaseV21&) = default;
};

struct ScopedCiCheckClaimsV21 {
  Uuid cluster_uuid{};
  Uuid repository_id{};
  Digest256 authority_scope{};
  std::uint64_t authority_epoch{0};
  Uuid job_id{};
  std::uint32_t attempt{1};
  Digest256 candidate_commit{};
  Digest256 candidate_tree{};
  Digest256 pipeline_definition_digest{};
  Digest256 policy_root{};
  std::uint64_t train_generation{0};
  Uuid lease_id{};
  std::uint64_t lease_expiry_unix_s{0};
  Digest256 runner_principal_id{};
  Digest256 runner_key_id{};
  std::uint64_t runner_key_epoch{0};
  std::int16_t exit_status{0};
  std::optional<Digest256> artifact_manifest_root{};

  friend bool operator==(const ScopedCiCheckClaimsV21&,
                         const ScopedCiCheckClaimsV21&) = default;
};

struct ScopedCiCheckReceiptV21 {
  ScopedCiCheckClaimsV21 claims{};
  format::w6::HfevSigAlg sig_alg{format::w6::HfevSigAlg::ed25519};
  Bytes signature{};

  friend bool operator==(const ScopedCiCheckReceiptV21&,
                         const ScopedCiCheckReceiptV21&) = default;
};

[[nodiscard]] ChecksResult<Digest256> compute_ci_check_signing_digest_v21(
    const ScopedCiCheckClaimsV21& claims, format::w6::HfevSigAlg sig_alg);

[[nodiscard]] ChecksResult<ScopedCiCheckReceiptV21> sign_ci_check_receipt_v21(
    const ScopedCiCheckClaimsV21& claims, format::w6::HfevSigAlg sig_alg,
    std::span<const Byte, 32> runner_ed25519_seed,
    const Ed25519PublicKey& runner_public_key, bool pem_armor_sshsig = false);

[[nodiscard]] ChecksError verify_ci_check_receipt_crypto_v21(
    const ScopedCiCheckReceiptV21& receipt,
    const Ed25519PublicKey& runner_public_key);

struct IngestedCiCheckOutcomeV21 {
  Digest256 receipt_digest{};
  bool idempotent_duplicate{false};
  bool check_passed{false};
  format::w6::HfevCheckCompletedPayload hfev_payload{};
};

// Single-use external-runner lease coordinator & CHECK_COMPLETED verifier.
// Zero privileged CI command execution occurs inside hfsd.
class ScopedCiCheckCoordinator {
 public:
  ScopedCiCheckCoordinator(const AuthorityScope& live_scope,
                           const policy::ClusterSecurityTrustStore& trust_store,
                           HfgpD4ArtifactPinTracker& pin_tracker) noexcept;

  void set_active_train_generation(const Uuid& repository_id,
                                   std::uint64_t train_generation);

  [[nodiscard]] ChecksError issue_runner_lease(const RunnerLeaseV21& lease);
  [[nodiscard]] ChecksError revoke_or_expire_lease(const Uuid& lease_id);
  [[nodiscard]] std::optional<RunnerLeaseV21> get_lease(
      const Uuid& lease_id) const;

  [[nodiscard]] ChecksResult<IngestedCiCheckOutcomeV21> ingest_check_completed(
      const ScopedCiCheckReceiptV21& receipt,
      const std::optional<CiArtifactManifestV21>& artifact_manifest,
      std::uint64_t now_unix_s, std::uint64_t raft_seq);

  [[nodiscard]] bool has_passing_check(const Uuid& repository_id,
                                       const Digest256& candidate_commit,
                                       std::uint64_t train_generation) const;

 private:
  struct ConsumedRecord {
    Digest256 receipt_digest{};
    IngestedCiCheckOutcomeV21 outcome{};
  };

  AuthorityScope live_scope_{};
  const policy::ClusterSecurityTrustStore& trust_store_;
  HfgpD4ArtifactPinTracker& pin_tracker_;

  mutable std::mutex mu_;
  std::map<Uuid, std::uint64_t> active_train_gen_by_repo_;
  std::map<Uuid, RunnerLeaseV21> leases_;
  std::map<Uuid, ConsumedRecord> consumed_by_lease_;
  std::set<std::tuple<Uuid, Digest256, std::uint64_t>> passing_candidates_;
};

}  // namespace harnessfs::git::checks
