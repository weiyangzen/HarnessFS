#pragma once

#include <harnessfs/capability/authorization/authorization.hpp>
#include <harnessfs/capability/token/token.hpp>
#include <harnessfs/capability/w6/scoped_session_security.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/secret_buffer.hpp>
#include <harnessfs/platform/ports/w6/wave6_capability_auth_port.hpp>
#include <harnessfs/security/ca/ca.hpp>
#include <harnessfs/session/session.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace harnessfs::capability::w6 {

using Ed25519PublicKey = platform::crypto::Ed25519PublicKey;
using Signature512 = format::Signature512;
using CapabilityOperation = platform::ports::CapabilityOperation;
using VerifiedCapabilityView = platform::ports::VerifiedCapabilityView;
using QuorumCertVerifyInput = platform::ports::QuorumCertVerifyInput;
using ReplayLedgerStats = platform::ports::ReplayLedgerStats;

// Disjoint 5-way cryptographic domain-separation tags (V22-GRILL-R2-27).
[[nodiscard]] std::string_view role_signing_domain_tag(KeyRole role) noexcept;

// Canonical BLAKE3 digest for a certified small-group voter configuration.
[[nodiscard]] Result<Digest256> compute_certified_voter_config_digest_v22(
    const AuthorityScope& scope, std::uint64_t config_epoch,
    std::span<const format::QuorumVoterKey> voters);

// Signs an HFEV v2.1 collaboration event using canonical OpenSSH SSHSIG v1
// binary envelope under fixed namespace "hfs-event-v2.1" (sig_alg == 2).
[[nodiscard]] Result<format::w6::CollabEventV21> sign_hfev_sshsig_v21(
    format::w6::CollabEventUnsignedV21 body,
    std::span<const Byte, 32> ed25519_seed);

struct NodeReceiptSignerBindingV22 {
  ScopedKeyDescriptor descriptor{};
  std::uint64_t signer_node_id{};
  Uuid device_incarnation{};

  friend bool operator==(const NodeReceiptSignerBindingV22&,
                         const NodeReceiptSignerBindingV22&) = default;
};

struct CiRunnerLeaseGrantV22 {
  AuthorityScope scope{};
  Uuid repository_id{};
  Uuid job_id{};
  std::uint32_t attempt{1};
  Digest256 candidate_commit{};
  Digest256 candidate_tree{};
  Digest256 pipeline_digest{};
  Digest256 policy_root{};
  std::uint64_t train_gen{};
  Uuid lease_id{};
  Digest256 runner_actor_key_id{};
  std::uint64_t issued_at_s{};
  std::uint64_t expires_at_s{};

  friend bool operator==(const CiRunnerLeaseGrantV22&,
                         const CiRunnerLeaseGrantV22&) = default;
};

struct CiRunnerLeaseTokenV22 {
  CiRunnerLeaseGrantV22 grant{};
  Digest256 issuer_key_id{};
  KeyEpoch issuer_key_epoch{1};
  Signature512 ed25519_signature{};

  friend bool operator==(const CiRunnerLeaseTokenV22&,
                         const CiRunnerLeaseTokenV22&) = default;
};

// Concrete SEC-010 implementation of PLT-013 Wave6CapabilityAuthPort enforcing:
// - Cell/scope/epoch-bound credentials, sessions, CI runner leases & handles
// - Strict 5-way cryptographic key-role domain separation (V22-GRILL-R2-27)
// - Zero-trust QuorumCertV21 verification (V22-GRILL-R2-26/27)
// - HFWR v2.2 receipt-transplant & replay fencing (V22-GRILL-R2-29)
// - Cross-incarnation monotonic HFS-FH-v2.2 handles (V22-GRILL-R2-36)
class Wave6SecurityEngine final
    : public platform::ports::w6::Wave6CapabilityAuthPort {
 public:
  explicit Wave6SecurityEngine(token::Policy policy = {},
                               token::ReplayLedgerConfig replay_config = {});

  [[nodiscard]] static Result<std::unique_ptr<Wave6SecurityEngine>>
  open_with_wal(const std::filesystem::path& wal_dir,
                token::Policy policy = {},
                token::ReplayLedgerConfig replay_config = {});

  // HandleKeyRing ("HFS-FH-v2.2") & cross-incarnation monotonic generation.
  [[nodiscard]] Status initialize_handle_keyring(
      const Uuid& cluster_id, KeyEpoch key_epoch,
      std::span<const Byte> master_key) noexcept;
  [[nodiscard]] Status rotate_handle_key(
      KeyEpoch new_key_epoch, std::span<const Byte> new_master_key) noexcept;
  [[nodiscard]] Status retire_previous_handle_key() noexcept;
  [[nodiscard]] Result<std::uint64_t> allocate_next_exposed_generation(
      InodeId exposed_ino);

  // Storage-node receipt signer, CI lease issuer & HFPR geometry bindings.
  [[nodiscard]] Status register_node_receipt_signer(
      const NodeReceiptSignerBindingV22& binding);
  [[nodiscard]] Status configure_local_product_receipt_signer(
      const NodeReceiptSignerBindingV22& binding,
      platform::crypto::FixedSecret<32> seed);
  [[nodiscard]] Status configure_local_v2_receipt_signer(
      const ScopedKeyDescriptor& descriptor,
      platform::crypto::FixedSecret<32> seed);
  [[nodiscard]] Status configure_local_ci_lease_issuer(
      const ScopedKeyDescriptor& descriptor,
      platform::crypto::FixedSecret<32> seed);
  [[nodiscard]] Status register_product_geometry(
      const format::w6::ProductRaidGeometryV22& geometry);

  // Per-cell / per-scope monotonic epoch fencing & session binding.
  [[nodiscard]] Status advance_authority_epoch(
      const AuthorityScope& next_scope);
  [[nodiscard]] std::uint64_t min_authority_epoch(
      const AuthorityScope& scope) const noexcept;
  [[nodiscard]] Status bind_scoped_session(
      const AuthorityScope& scope, const Uuid& principal_id,
      const session::StateMachine& session_sm,
      const session::SessionToken& session_token, session::Term term,
      std::uint64_t server_now_s);
  [[nodiscard]] Status authorize_scoped_session_action(
      std::span<const Byte> token_bytes,
      const session::StateMachine& session_sm,
      const session::SessionToken& session_token, session::Term term,
      std::uint64_t server_now_s, const AuthorityScope& expected_scope,
      CapabilityOperation required_op);

  // 5-way role-separated explicit message attestation.
  [[nodiscard]] Result<Signature512> sign_role_bound_attestation(
      const Digest256& key_id, KeyRole required_role,
      const AuthorityScope& scope, std::span<const Byte, 32> seed,
      std::span<const Byte> payload) const;
  [[nodiscard]] Status verify_role_bound_attestation(
      const Digest256& key_id, KeyRole required_role,
      const AuthorityScope& expected_scope, std::span<const Byte> payload,
      const Signature512& signature) const;

  // Extended Wave-6 verifiers for slot-pinned & complete-stripe HFWR v2.2,
  // scoped QuorumCertV21, and atomic CI runner lease consumption.
  [[nodiscard]] Status verify_product_write_receipt_slot_v22(
      const format::w6::ProductWriteReceiptV22& receipt,
      const format::w6::ProductStripeLayoutV22& expected_layout,
      std::uint32_t expected_flat_index,
      const Digest256& expected_shard_leaf_digest) const;
  [[nodiscard]] Status verify_complete_stripe_receipts_v22(
      std::span<const format::w6::ProductWriteReceiptV22> full_receipts,
      const format::w6::ProductStripeLayoutV22& expected_layout,
      const format::w6::ProductRaidGeometryV22& expected_geometry) const;
  [[nodiscard]] Status verify_scoped_quorum_cert_v21(
      const QuorumCertVerifyInput& input, const AuthorityScope& expected_scope,
      format::QuorumPurposeTag expected_purpose,
      std::uint64_t min_raft_term = 1ULL) const;
  [[nodiscard]] Status verify_scoped_collab_event_v21(
      const format::w6::CollabEventV21& event,
      const AuthorityScope& expected_scope) const;

  [[nodiscard]] Result<CiRunnerLeaseTokenV22> issue_ci_runner_lease_v22(
      const CiRunnerLeaseGrantV22& grant) const;
  [[nodiscard]] Status verify_ci_runner_lease_v22(
      const CiRunnerLeaseTokenV22& lease_token,
      const AuthorityScope& expected_scope, std::uint64_t now_s) const;
  [[nodiscard]] Status verify_and_consume_ci_check_completed_v22(
      const CiRunnerLeaseTokenV22& lease_token,
      const format::w6::CollabEventV21& check_event,
      std::span<const Byte> canonical_check_payload,
      const AuthorityScope& expected_scope, std::uint64_t now_s);

  // cf_cluster_security persistence & Raft HFSC 24 revocation integration.
  [[nodiscard]] Status apply_committed_hfsc_revoke(
      const format::RaftCommandV2& cmd, std::uint64_t commit_index,
      std::uint64_t term, std::uint64_t durable_commit_index,
      security::ca::StateMachine* ca_sm = nullptr);
  [[nodiscard]] Result<Bytes> export_cluster_security_snapshot(
      const Uuid& cluster_uuid, std::uint64_t last_applied_raft_index) const;
  [[nodiscard]] Status restore_cluster_security_snapshot(
      std::span<const Byte> encoded);

  // CapabilityAuthPort overrides:
  [[nodiscard]] Status register_key_role(
      const ScopedKeyDescriptor& descriptor) override;
  [[nodiscard]] Status revoke_issuer(const Digest256& issuer_id,
                                     std::uint64_t revoke_epoch) override;
  [[nodiscard]] Result<VerifiedCapabilityView> verify_capability(
      std::span<const Byte> token_bytes, std::uint64_t now_s,
      const AuthorityScope& expected_scope) override;
  [[nodiscard]] Status check_and_mark_replay(
      std::span<const Byte, 16> token_id, std::uint64_t expires_at_s,
      std::uint64_t now_s) override;
  [[nodiscard]] Result<format::DurableReceiptV2> sign_receipt_v2(
      const format::DurableReceiptV2& unsigned_receipt) override;
  [[nodiscard]] Status verify_receipt_v2(
      const format::DurableReceiptV2& receipt) const override;
  [[nodiscard]] Status verify_quorum_cert_v21(
      const QuorumCertVerifyInput& input) const override;
  [[nodiscard]] Status authorize_fenced_action(
      const VerifiedCapabilityView& capability, CapabilityOperation required_op,
      std::uint64_t current_epoch) const override;
  [[nodiscard]] ReplayLedgerStats replay_stats() const noexcept override;

  // Wave6CapabilityAuthPort overrides:
  [[nodiscard]] Result<platform::cluster::EncodedHandle>
  mint_scoped_file_handle_v22(
      const AuthorityScope& scope, InodeId exposed_ino,
      std::uint64_t cross_incarnation_monotonic_gen) const override;
  [[nodiscard]] Result<platform::cluster::FileHandleClaims>
  verify_scoped_file_handle_v22(
      const AuthorityScope& expected_scope,
      const platform::cluster::EncodedHandle& handle) const override;
  [[nodiscard]] Result<format::w6::ProductWriteReceiptV22>
  sign_product_write_receipt_v22(
      const format::w6::ProductWriteReceiptV22& unsigned_receipt) override;
  [[nodiscard]] Status verify_product_write_receipt_v22(
      const format::w6::ProductWriteReceiptV22& receipt,
      const format::w6::ProductStripeLayoutV22& expected_layout) const override;
  [[nodiscard]] Status verify_collab_event_v21(
      const format::w6::CollabEventV21& event) const override;
  [[nodiscard]] Status verify_key_role_isolation(
      const Digest256& key_id, KeyRole required_role,
      const AuthorityScope& expected_scope) const override;

 private:
  struct DigestHash {
    std::size_t operator()(const Digest256& d) const noexcept;
  };
  struct UuidHash {
    std::size_t operator()(const Uuid& u) const noexcept;
  };
  struct InodeGenState {
    std::uint64_t max_minted_gen{0};
    std::uint64_t active_min_gen{0};
  };

  [[nodiscard]] std::uint64_t effective_min_epoch_locked(
      const AuthorityScope& scope) const noexcept;
  [[nodiscard]] Result<token::VerifiedCapability> verify_capability_decoded(
      std::span<const Byte> token_bytes, std::uint64_t now_s,
      const AuthorityScope& expected_scope) const;

  token::Policy policy_{};
  platform::ports::KeyRoleRegistry registry_{};
  platform::cluster::HandleKeyRing handle_keyring_{};
  Wave6ScopedSessionFenceManager session_fences_{};

  mutable std::shared_mutex mu_;
  std::unordered_map<Digest256, ScopedKeyDescriptor, DigestHash> keys_by_id_;
  std::unordered_map<Ed25519PublicKey, Digest256, DigestHash> key_id_by_pubkey_;
  std::unordered_map<std::uint64_t, NodeReceiptSignerBindingV22>
      node_receipt_by_node_id_;
  std::unordered_map<Digest256, std::uint64_t, DigestHash> revoked_keys_;
  std::unordered_map<Digest256, format::w6::ProductRaidGeometryV22, DigestHash>
      geometries_by_id_;
  std::unordered_set<Uuid, UuidHash> consumed_ci_leases_;
  mutable std::unordered_map<InodeId, InodeGenState> inode_gen_by_ino_;

  std::uint64_t global_min_epoch_{0};
  token::ReplayLedger replay_ledger_;
  std::unique_ptr<token::WalRevocationLog> wal_revocations_;

  bool has_local_product_receipt_signer_{false};
  NodeReceiptSignerBindingV22 local_product_receipt_binding_{};
  platform::crypto::FixedSecret<32> local_product_receipt_seed_{};

  bool has_local_v2_receipt_signer_{false};
  ScopedKeyDescriptor local_v2_receipt_desc_{};
  platform::crypto::FixedSecret<32> local_v2_receipt_seed_{};

  bool has_local_ci_lease_issuer_{false};
  ScopedKeyDescriptor local_ci_lease_issuer_desc_{};
  platform::crypto::FixedSecret<32> local_ci_lease_issuer_seed_{};
};

// Narrow DI port factory for PLT-016 / leaf test injection.
[[nodiscard]] std::unique_ptr<platform::ports::w6::Wave6CapabilityAuthPort>
make_wave6_capability_auth_port(token::Policy policy = {},
                                token::ReplayLedgerConfig replay_config = {});

}  // namespace harnessfs::capability::w6
