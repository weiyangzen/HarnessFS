#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/publication/idempotency_and_refs.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/platform/ports/w6/wave6_capability_auth_port.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace harnessfs::git::review {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = format::Digest256;
using Ed25519PublicKey = platform::crypto::Ed25519PublicKey;
using AuthorityScope = platform::ports::AuthorityScope;

inline constexpr Byte kHfevStreamLogPrefix0x43 = 0x43U;
inline constexpr Byte kMrProjectionPrefix0x44 = 0x44U;
inline constexpr Byte kMrEntityProjectionPrefix0x45 = 0x45U;

enum class EntitySubkind0x45 : std::uint8_t {
  review_thread = 1,
  approval_vote = 2,
  ci_check = 3,
  train_entry = 4,
};

enum class ReviewErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  format_invalid = 2,
  unsupported_sig_alg = 3,
  sshsig_malformed = 4,
  sshsig_namespace_mismatch = 5,
  signature_invalid = 6,
  key_untrusted_or_revoked = 7,
  key_role_violation = 8,
  authority_scope_mismatch = 9,
  cluster_uuid_mismatch = 10,
  payload_digest_mismatch = 11,
  duplicate_stream_sequence = 12,
  stream_sequence_out_of_order = 13,
  previous_event_mismatch = 14,
  unknown_referenced_entity = 15,
};

struct ReviewError {
  ReviewErrc code{ReviewErrc::none};
  format::FormatError format_error{};
  std::string detail{};

  friend bool operator==(const ReviewError&, const ReviewError&) = default;
};

template <class T>
class ReviewResult {
 public:
  static ReviewResult success(T value) {
    ReviewResult r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static ReviewResult failure(ReviewErrc code, std::string detail = {},
                              format::FormatError ferr = {}) {
    ReviewResult r;
    r.error_ = {code, ferr, std::move(detail)};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const ReviewError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  ReviewError error_{};
};

using HfevTypedPayloadV21 = std::variant<
    format::w6::HfevMrCreatedPayload, format::w6::HfevMrUpdatedPayload,
    format::w6::HfevReviewCommentPayload, format::w6::HfevReviewResolvedPayload,
    format::w6::HfevApprovalGrantedPayload,
    format::w6::HfevApprovalRevokedPayload,
    format::w6::HfevCheckCompletedPayload, format::w6::HfevTrainStatePayload>;

// OpenSSH PROTOCOL.sshsig v1 (ssh-ed25519 + sha256) signer, PEM armor & verifier.
[[nodiscard]] ReviewResult<Bytes> sign_sshsig_ed25519_v1(
    std::span<const Byte, 32> ed25519_seed,
    const Ed25519PublicKey& public_key, std::string_view ssh_namespace,
    std::span<const Byte> message, bool pem_armor = false);

[[nodiscard]] ReviewError verify_sshsig_ed25519_v1(
    std::span<const Byte> sig_blob_or_pem,
    const Ed25519PublicKey& expected_public_key,
    std::string_view expected_namespace, std::span<const Byte> message);

[[nodiscard]] std::string armor_sshsig_pem(std::span<const Byte> binary_sshsig);
[[nodiscard]] ReviewResult<Bytes> dearmor_sshsig_pem(std::string_view pem_text);

// Algorithm-bound HFEV v2.1 signing & verification (Ed25519 + SSHSIG "hfs-event-v2.1").
[[nodiscard]] ReviewResult<format::w6::CollabEventV21> sign_hfev_sshsig_v21(
    format::w6::CollabEventUnsignedV21 body,
    std::span<const Byte, 32> ed25519_seed,
    const Ed25519PublicKey& public_key, bool pem_armor = false);

[[nodiscard]] ReviewError verify_hfev_signature_v21(
    const format::w6::CollabEventV21& ev,
    const Ed25519PublicKey& actor_public_key);

// Frozen 8-kind canonical LE payload dispatch & digest verification.
[[nodiscard]] format::w6::HfevEventKind payload_event_kind(
    const HfevTypedPayloadV21& payload) noexcept;

[[nodiscard]] ReviewResult<Bytes> encode_typed_hfev_payload(
    const HfevTypedPayloadV21& payload);

[[nodiscard]] ReviewResult<HfevTypedPayloadV21> decode_typed_hfev_payload(
    format::w6::HfevEventKind kind, std::span<const Byte> payload_bytes);

// Canonical RocksDB cf_version_refs 0x43..0x45 key constructors.
[[nodiscard]] Bytes make_cf_hfev_log_key_0x43(const Uuid& repository_id,
                                              const Digest256& stream_id,
                                              std::uint64_t stream_sequence);
[[nodiscard]] Bytes make_cf_mr_proj_key_0x44(const Uuid& repository_id,
                                             const Uuid& mr_id);
[[nodiscard]] Bytes make_cf_entity_proj_key_0x45(const Uuid& repository_id,
                                                 const Uuid& owner_id,
                                                 EntitySubkind0x45 subkind,
                                                 const Digest256& entity_id);

[[nodiscard]] ReviewResult<Bytes> encode_hfev_log_record_0x43(
    const format::w6::CollabEventV21& ev,
    std::span<const Byte> canonical_payload);
[[nodiscard]] ReviewResult<std::pair<format::w6::CollabEventV21, Bytes>>
decode_hfev_log_record_0x43(std::span<const Byte> record_bytes);

struct MaterializedMergeRequestV21 {
  Uuid repository_id{};
  Uuid mr_id{};
  Bytes source_ref{};
  Bytes target_ref{};
  Digest256 initial_head_commit{};
  Digest256 current_head_commit{};
  Digest256 title_digest{};
  std::uint64_t revision{1};
  Digest256 creator_key_id{};
  Digest256 last_event_id{};
  std::uint32_t open_thread_count{0};
  std::uint32_t resolved_thread_count{0};
  std::uint32_t active_approval_count{0};
  std::uint8_t latest_train_state{0};

  friend bool operator==(const MaterializedMergeRequestV21&,
                         const MaterializedMergeRequestV21&) = default;
};

struct MaterializedReviewThreadV21 {
  Uuid mr_id{};
  Digest256 comment_event_id{};
  Bytes anchor_path{};
  Digest256 commit_id{};
  std::uint32_t line_no{0};
  Digest256 body_digest{};
  Digest256 author_key_id{};
  bool resolved{false};
  std::uint8_t resolution_verdict{0};
  std::optional<Digest256> resolved_by_event_id{};

  friend bool operator==(const MaterializedReviewThreadV21&,
                         const MaterializedReviewThreadV21&) = default;
};

struct MaterializedApprovalRecordV21 {
  Uuid mr_id{};
  Digest256 approval_event_id{};
  Digest256 approver_key_id{};
  std::uint64_t approver_key_epoch{0};
  Digest256 target_head_commit{};
  Digest256 target_tree{};
  std::uint64_t codeowners_epoch{0};
  bool revoked{false};
  std::uint8_t revoke_reason{0};

  friend bool operator==(const MaterializedApprovalRecordV21&,
                         const MaterializedApprovalRecordV21&) = default;
};

struct MaterializedCheckRecordV21 {
  Uuid job_id{};
  Digest256 check_event_id{};
  std::uint32_t attempt{0};
  Digest256 candidate_commit{};
  Digest256 candidate_tree{};
  Digest256 pipeline_digest{};
  std::uint64_t train_gen{0};
  Uuid lease_id{};
  std::int16_t exit_status{0};
  std::optional<Digest256> artifact_root{};

  friend bool operator==(const MaterializedCheckRecordV21&,
                         const MaterializedCheckRecordV21&) = default;
};

struct MaterializedTrainRecordV21 {
  Uuid train_id{};
  Digest256 train_event_id{};
  std::uint64_t train_gen{0};
  std::uint8_t state{0};
  Uuid mr_id{};
  Digest256 base_commit{};
  std::optional<Digest256> spec_commit{};

  friend bool operator==(const MaterializedTrainRecordV21&,
                         const MaterializedTrainRecordV21&) = default;
};

// Epoch-aware collaboration signer trust & revocation registry (KeyRole::developer_ci).
class CollabSignerRegistry {
 public:
  [[nodiscard]] ReviewError register_signer(
      const platform::ports::ScopedKeyDescriptor& descriptor);
  [[nodiscard]] ReviewError revoke_signer_epoch(const Digest256& key_id,
                                                std::uint64_t key_epoch);
  [[nodiscard]] ReviewError revoke_signer_all(const Digest256& key_id);

  [[nodiscard]] ReviewResult<platform::ports::ScopedKeyDescriptor>
  resolve_trusted_signer(const Digest256& key_id, std::uint64_t key_epoch,
                         const Uuid& expected_cluster_uuid,
                         const Digest256& expected_authority_scope,
                         platform::ports::KeyRole required_role =
                             platform::ports::KeyRole::developer_ci) const;

 private:
  struct Entry {
    platform::ports::ScopedKeyDescriptor descriptor{};
    bool revoked{false};
  };

  mutable std::mutex mu_;
  std::map<std::pair<Digest256, std::uint64_t>, Entry> keys_;
};

struct AppendedHfevOutcome {
  Digest256 event_id{};
  std::uint64_t stream_sequence{0};
  std::vector<format::w6::ApplyKvDeltaV22> kv_deltas_0x43_to_0x45{};
};

class HfevEventLogEngine {
 public:
  explicit HfevEventLogEngine(
      const CollabSignerRegistry& signer_registry,
      std::optional<AuthorityScope> pinned_live_scope = std::nullopt,
      const platform::ports::w6::Wave6CapabilityAuthPort* auth_port =
          nullptr) noexcept;

  [[nodiscard]] ReviewResult<AppendedHfevOutcome> append_event(
      const format::w6::CollabEventV21& event,
      const HfevTypedPayloadV21& typed_payload);

  [[nodiscard]] ReviewResult<AppendedHfevOutcome> append_raw_event(
      const format::w6::CollabEventV21& event,
      std::span<const Byte> canonical_payload);

  [[nodiscard]] ReviewError replay_from_0x43_kv(
      const std::map<Bytes, Bytes>& cf_version_refs_kv);

  [[nodiscard]] std::optional<MaterializedMergeRequestV21> get_merge_request(
      const Uuid& repository_id, const Uuid& mr_id) const;
  [[nodiscard]] std::vector<MaterializedReviewThreadV21> list_review_threads(
      const Uuid& repository_id, const Uuid& mr_id) const;
  [[nodiscard]] std::vector<MaterializedApprovalRecordV21> list_approvals(
      const Uuid& repository_id, const Uuid& mr_id) const;
  [[nodiscard]] std::vector<MaterializedCheckRecordV21> list_checks(
      const Uuid& repository_id) const;
  [[nodiscard]] std::vector<MaterializedTrainRecordV21> list_train_records(
      const Uuid& repository_id, const Uuid& mr_id) const;

  [[nodiscard]] std::map<Bytes, Bytes> materialized_cf_kv() const;
  [[nodiscard]] Digest256 compute_projection_digest() const;

 private:
  struct StreamTip {
    Uuid origin_cluster_uuid{};
    Uuid repository_id{};
    std::uint64_t last_sequence{0};
    Digest256 last_event_id{};
  };

  [[nodiscard]] ReviewResult<AppendedHfevOutcome> apply_verified_locked(
      const format::w6::CollabEventV21& event,
      std::span<const Byte> canonical_payload,
      const HfevTypedPayloadV21& decoded_payload);

  const CollabSignerRegistry& signer_registry_;
  std::optional<AuthorityScope> pinned_live_scope_{};
  const platform::ports::w6::Wave6CapabilityAuthPort* auth_port_{nullptr};

  mutable std::mutex mu_;
  std::optional<Uuid> dr_origin_cluster_uuid_{};
  std::map<Digest256, StreamTip> stream_tips_;
  std::map<std::pair<Uuid, Uuid>, MaterializedMergeRequestV21> mrs_;
  std::map<std::pair<Uuid, Digest256>, MaterializedReviewThreadV21> threads_;
  std::map<std::pair<Uuid, Digest256>, MaterializedApprovalRecordV21> approvals_;
  std::map<std::pair<Uuid, Digest256>, MaterializedCheckRecordV21> checks_;
  std::map<std::pair<Uuid, Digest256>, MaterializedTrainRecordV21> trains_;
  std::map<Bytes, Bytes> cf_kv_0x43_0x45_;
};

}  // namespace harnessfs::git::review
