#pragma once

#include "harnessfs/capability/token/token.hpp"
#include "harnessfs/format/quorum_cert_v21.hpp"
#include "harnessfs/format/v2.hpp"
#include "harnessfs/platform/crypto/secret_buffer.hpp"
#include "harnessfs/platform/ports/capability_auth_port.hpp"
#include "harnessfs/security/ca/ca.hpp"
#include "harnessfs/session/session.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <unordered_map>
#include <utility>

namespace harnessfs::capability::authorization {

enum class Decision : std::uint8_t { deny = 0, allow = 1 };

// Request omits caller-supplied session liveness/expiry/clock fields; Gate
// queries live session::StateMachine and the server wall clock directly.
struct Request {
  token::ClusterId cluster{};
  token::PrincipalId principal{};
  token::ObjectId object{};
  token::Operation operation{};
  session::Term term{};
  session::SessionToken session{};
};

// Gate binds capability verification directly to live session::StateMachine,
// server wall clock, optional KeyRoleRegistry, and a bounded ReplayLedger.
class Gate final {
 public:
  Gate() = default;
  Gate(token::Verifier verifier, const session::StateMachine* session_sm,
       std::function<std::uint64_t()> server_clock = {},
       std::shared_ptr<token::ReplayLedger> replay_ledger = {},
       std::optional<token::AuthorityScope> expected_scope = std::nullopt,
       const platform::ports::KeyRoleRegistry* key_registry = nullptr);

  [[nodiscard]] Decision authorize(
      std::span<const std::byte> encoded, const Request& request) const noexcept;

  template <class Mutation>
    requires std::invocable<Mutation>
  Decision authorize_and_apply(std::span<const std::byte> encoded,
                               const Request& request,
                               Mutation&& mutation) const {
    const auto decision = authorize(encoded, request);
    if (decision == Decision::deny) return decision;
    std::invoke(std::forward<Mutation>(mutation));
    return Decision::allow;
  }

 private:
  token::Verifier verifier_{};
  const session::StateMachine* session_sm_{nullptr};
  std::function<std::uint64_t()> server_clock_{};
  std::shared_ptr<token::ReplayLedger> replay_ledger_{};
  std::optional<token::AuthorityScope> expected_scope_{};
  const platform::ports::KeyRoleRegistry* key_registry_{nullptr};
};

// Concrete PLT-011 CapabilityAuthPort implementation enforcing 5-way
// KeyRoleRegistry isolation, Ed25519 capability verification, time-bucketed
// replay protection, HFSR v2 receipt sign/verify, QuorumCertV21 verification,
// and Raft-replicated HFSC 24 issuer revocation + cluster epoch fencing.
class CapabilityAuthService final : public platform::ports::CapabilityAuthPort {
 public:
  explicit CapabilityAuthService(token::Policy policy = {},
                                 token::ReplayLedgerConfig replay_config = {});

  [[nodiscard]] static platform::ports::Result<
      std::unique_ptr<CapabilityAuthService>>
  open_with_wal(const std::filesystem::path& wal_dir,
                token::Policy policy = {},
                token::ReplayLedgerConfig replay_config = {});

  [[nodiscard]] platform::ports::Status configure_local_receipt_signer(
      const platform::ports::ScopedKeyDescriptor& descriptor,
      platform::crypto::FixedSecret<32> seed);

  [[nodiscard]] platform::ports::Status apply_committed_hfsc_revoke(
      const format::RaftCommandV2& cmd, std::uint64_t commit_index,
      std::uint64_t term, std::uint64_t durable_commit_index,
      security::ca::StateMachine* ca_sm = nullptr);

  [[nodiscard]] platform::ports::Status authorize_session_action(
      std::span<const platform::ports::Byte> token_bytes,
      const session::StateMachine& session_sm,
      const session::SessionToken& session_token, session::Term term,
      std::uint64_t server_now_s,
      const platform::ports::AuthorityScope& expected_scope,
      platform::ports::CapabilityOperation required_op);

  [[nodiscard]] std::uint64_t min_cluster_epoch() const noexcept;

  // CapabilityAuthPort overrides:
  [[nodiscard]] platform::ports::Status register_key_role(
      const platform::ports::ScopedKeyDescriptor& descriptor) override;
  [[nodiscard]] platform::ports::Status revoke_issuer(
      const platform::ports::Digest256& issuer_id,
      std::uint64_t revoke_epoch) override;
  [[nodiscard]] platform::ports::Result<platform::ports::VerifiedCapabilityView>
  verify_capability(
      std::span<const platform::ports::Byte> token_bytes, std::uint64_t now_s,
      const platform::ports::AuthorityScope& expected_scope) override;
  [[nodiscard]] platform::ports::Status check_and_mark_replay(
      std::span<const platform::ports::Byte, 16> token_id,
      std::uint64_t expires_at_s, std::uint64_t now_s) override;
  [[nodiscard]] platform::ports::Result<format::DurableReceiptV2>
  sign_receipt_v2(const format::DurableReceiptV2& unsigned_receipt) override;
  [[nodiscard]] platform::ports::Status verify_receipt_v2(
      const format::DurableReceiptV2& receipt) const override;
  [[nodiscard]] platform::ports::Status verify_quorum_cert_v21(
      const platform::ports::QuorumCertVerifyInput& input) const override;
  [[nodiscard]] platform::ports::Status authorize_fenced_action(
      const platform::ports::VerifiedCapabilityView& capability,
      platform::ports::CapabilityOperation required_op,
      std::uint64_t current_epoch) const override;
  [[nodiscard]] platform::ports::ReplayLedgerStats replay_stats()
      const noexcept override;

 private:
  struct DigestHash {
    std::size_t operator()(
        const platform::ports::Digest256& d) const noexcept;
  };

  [[nodiscard]] platform::ports::Result<token::VerifiedCapability>
  verify_capability_decoded(
      std::span<const platform::ports::Byte> token_bytes, std::uint64_t now_s,
      const platform::ports::AuthorityScope& expected_scope) const;

  token::Policy policy_{};
  platform::ports::KeyRoleRegistry registry_{};
  mutable std::shared_mutex mu_;
  std::unordered_map<platform::ports::Digest256,
                     platform::ports::ScopedKeyDescriptor, DigestHash>
      issuer_keys_;
  std::unordered_map<platform::ports::Digest256,
                     platform::ports::ScopedKeyDescriptor, DigestHash>
      receipt_keys_;
  std::unordered_map<platform::crypto::Ed25519PublicKey,
                     platform::ports::Digest256, DigestHash>
      registered_key_ids_;
  std::unordered_map<platform::ports::Digest256, std::uint64_t, DigestHash>
      revoked_issuers_;
  std::uint64_t min_cluster_epoch_{0};
  token::ReplayLedger replay_ledger_;
  bool has_local_receipt_signer_{false};
  platform::ports::Digest256 local_receipt_key_id_{};
  platform::ports::KeyEpoch local_receipt_key_epoch_{0};
  platform::ports::AuthorityScope local_receipt_scope_{};
  platform::crypto::FixedSecret<32> local_receipt_seed_{};
  std::unique_ptr<token::WalRevocationLog> wal_revocations_;
};

}  // namespace harnessfs::capability::authorization
