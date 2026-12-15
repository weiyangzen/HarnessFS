#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string_view>
#include <unordered_map>

namespace harnessfs::platform::ports {

enum class KeyRole : std::uint8_t {
  consensus_voter = 1,
  capability_issuer = 2,
  node_receipt = 3,
  mtls_transport = 4,
  developer_ci = 5,
};

[[nodiscard]] constexpr bool is_valid_key_role(KeyRole role) noexcept {
  const auto raw = static_cast<std::uint8_t>(role);
  return raw >= 1 && raw <= 5;
}

[[nodiscard]] std::string_view to_string(KeyRole role) noexcept;

struct ScopedKeyDescriptor {
  Digest256 key_id{};
  KeyRole role{KeyRole::consensus_voter};
  KeyEpoch key_epoch{};
  Ed25519PublicKey public_key{};
  AuthorityScope scope{};

  friend bool operator==(const ScopedKeyDescriptor&,
                         const ScopedKeyDescriptor&) = default;
};

enum class CapabilityOperation : std::uint16_t {
  read_data = 1,
  write_data = 2,
  read_metadata = 3,
  write_metadata = 4,
  stage_shard = 5,
  seal_shard = 6,
  erase_gc = 7,
  admin_control = 8,
};

struct CapabilityGrant {
  std::array<Byte, 16> token_id{};
  Digest256 issuer_id{};
  KeyEpoch key_epoch{};
  AuthorityScope scope{};
  CapabilityOperation operation{CapabilityOperation::read_data};
  InodeId target_ino{};
  Digest256 target_object_id{};
  std::uint64_t issued_at_s{};
  std::uint64_t expires_at_s{};

  friend bool operator==(const CapabilityGrant&,
                         const CapabilityGrant&) = default;
};

struct VerifiedCapabilityView {
  CapabilityGrant grant{};
  bool verified{false};

  friend bool operator==(const VerifiedCapabilityView&,
                         const VerifiedCapabilityView&) = default;
};

struct QuorumCertVerifyInput {
  format::QuorumCertV21 cert{};
  format::ResolvedVoterConfig old_config{};
  std::optional<format::ResolvedVoterConfig> new_config{};
  Digest256 expected_payload_digest{};
  std::uint64_t committed_features{format::kCommunityV2FullMask};
};

struct ReplayLedgerStats {
  std::size_t active_entries{};
  std::size_t capacity{};
  std::uint64_t rejected_replays{};
  std::uint64_t overload_rejections{};

  friend constexpr bool operator==(const ReplayLedgerStats&,
                                   const ReplayLedgerStats&) = default;
};

// Enforces strict 5-way key-role isolation across consensus_voter,
// capability_issuer, node_receipt, mtls_transport, and developer_ci keys.
class KeyRoleRegistry final {
 public:
  [[nodiscard]] Status register_key(const ScopedKeyDescriptor& descriptor);
  [[nodiscard]] Status verify_role(const Digest256& key_id,
                                   KeyRole expected_role) const;
  [[nodiscard]] Status verify_public_key_role(
      const Ed25519PublicKey& public_key, KeyRole expected_role) const;
  [[nodiscard]] Status revoke_key(const Digest256& key_id);
  void clear() noexcept;

 private:
  struct DigestHash {
    std::size_t operator()(const Digest256& d) const noexcept;
  };
  struct KeyEntry {
    ScopedKeyDescriptor descriptor{};
    bool revoked{false};
  };
  struct PublicKeyBinding {
    KeyRole role{KeyRole::consensus_voter};
    bool revoked{false};
  };

  mutable std::shared_mutex mutex_;
  std::unordered_map<Digest256, KeyEntry, DigestHash> by_key_id_;
  std::unordered_map<Ed25519PublicKey, PublicKeyBinding, DigestHash>
      by_public_key_;
};

[[nodiscard]] Status validate_key_role_binding(
    const ScopedKeyDescriptor& descriptor, KeyRole expected_role) noexcept;

class CapabilityAuthPort {
 public:
  virtual ~CapabilityAuthPort() = default;

  [[nodiscard]] virtual Status register_key_role(
      const ScopedKeyDescriptor& descriptor) = 0;
  [[nodiscard]] virtual Status revoke_issuer(const Digest256& issuer_id,
                                             std::uint64_t revoke_epoch) = 0;
  [[nodiscard]] virtual Result<VerifiedCapabilityView> verify_capability(
      std::span<const Byte> token, std::uint64_t now_s,
      const AuthorityScope& expected_scope) = 0;
  [[nodiscard]] virtual Status check_and_mark_replay(
      std::span<const Byte, 16> token_id, std::uint64_t expires_at_s,
      std::uint64_t now_s) = 0;
  [[nodiscard]] virtual Result<format::DurableReceiptV2> sign_receipt_v2(
      const format::DurableReceiptV2& unsigned_receipt) = 0;
  [[nodiscard]] virtual Status verify_receipt_v2(
      const format::DurableReceiptV2& receipt) const = 0;
  [[nodiscard]] virtual Status verify_quorum_cert_v21(
      const QuorumCertVerifyInput& input) const = 0;
  [[nodiscard]] virtual Status authorize_fenced_action(
      const VerifiedCapabilityView& capability,
      CapabilityOperation required_op, std::uint64_t current_epoch) const = 0;
  [[nodiscard]] virtual ReplayLedgerStats replay_stats() const noexcept = 0;
};

}  // namespace harnessfs::platform::ports
