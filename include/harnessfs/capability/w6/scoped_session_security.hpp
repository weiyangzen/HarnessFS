#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/port_types.hpp>
#include <harnessfs/session/session.hpp>

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::capability::w6 {

using Byte = platform::ports::Byte;
using Bytes = platform::ports::Bytes;
using Uuid = platform::ports::Uuid;
using CellUuid = platform::ports::CellUuid;
using Digest256 = platform::ports::Digest256;
using AuthorityScope = platform::ports::AuthorityScope;
using InodeId = platform::ports::InodeId;
using KeyEpoch = platform::ports::KeyEpoch;
using KeyRole = platform::ports::KeyRole;
using PortErrc = platform::ports::PortErrc;
using Status = platform::ports::Status;
template <class T>
using Result = platform::ports::Result<T>;
using ScopedKeyDescriptor = platform::ports::ScopedKeyDescriptor;

inline constexpr std::string_view kWave6ClusterSecurityStorageKey =
    "w6_cluster_security_v22";
inline constexpr std::array<Byte, 4> kWave6ClusterSecurityMagic{'H', 'F', 'C', 'S'};
inline constexpr format::SchemaVersion kWave6ClusterSecurityVersion{2, 2};

struct Wave6AuthorityScopeKey {
  Uuid cluster_uuid{};
  CellUuid cell_uuid{};
  Digest256 authority_scope_id{};

  friend auto operator<=>(const Wave6AuthorityScopeKey&,
                          const Wave6AuthorityScopeKey&) = default;
};

[[nodiscard]] Wave6AuthorityScopeKey make_scope_key(
    const AuthorityScope& scope) noexcept;
[[nodiscard]] bool is_valid_wave6_scope(const AuthorityScope& scope) noexcept;
[[nodiscard]] bool wave6_scope_identity_equal(
    const AuthorityScope& a, const AuthorityScope& b) noexcept;

struct ScopedSessionFenceRecordV22 {
  session::SessionToken session_token{};
  session::Term raft_term{};
  AuthorityScope bound_scope{};
  Uuid principal_id{};
  std::uint64_t expires_at_unix_s{};
  bool fenced{false};

  friend bool operator==(const ScopedSessionFenceRecordV22&,
                         const ScopedSessionFenceRecordV22&) = default;
};

// Thread-safe Wave-6 cell/scope/epoch-bound session fence table. Advancing
// authority_epoch for a (cluster_uuid, cell_uuid, authority_scope_id) fences
// all prior-epoch sessions in that scope without disturbing other cells.
class Wave6ScopedSessionFenceManager final {
 public:
  Wave6ScopedSessionFenceManager() = default;

  [[nodiscard]] Status bind_session(
      const AuthorityScope& scope, const Uuid& principal_id,
      const session::StateMachine& session_sm,
      const session::SessionToken& token, session::Term term,
      std::uint64_t server_now_s);

  [[nodiscard]] Status verify_session(
      const AuthorityScope& expected_scope, const Uuid& expected_principal,
      const session::StateMachine& session_sm,
      const session::SessionToken& token, session::Term term,
      std::uint64_t server_now_s) const;

  [[nodiscard]] Status advance_scope_epoch(const AuthorityScope& next_scope);
  [[nodiscard]] std::size_t fence_principal_sessions(const Uuid& principal_id);
  [[nodiscard]] Status fence_session(const session::SessionToken& token);

  [[nodiscard]] std::uint64_t min_authority_epoch(
      const AuthorityScope& scope) const noexcept;
  [[nodiscard]] std::vector<AuthorityScope> exported_scope_watermarks() const;
  [[nodiscard]] Status restore_scope_watermarks(
      std::span<const AuthorityScope> watermarks);
  void clear() noexcept;

 private:
  mutable std::shared_mutex mu_;
  std::map<Wave6AuthorityScopeKey, std::uint64_t> min_epoch_by_scope_;
  std::map<session::SessionToken, ScopedSessionFenceRecordV22> bound_sessions_;
};

struct PersistedNodeReceiptBindingV22 {
  std::uint64_t signer_node_id{};
  Digest256 key_id{};
  Uuid device_incarnation{};

  friend bool operator==(const PersistedNodeReceiptBindingV22&,
                         const PersistedNodeReceiptBindingV22&) = default;
};

struct PersistedRevocationEntryV22 {
  Digest256 key_id{};
  std::uint64_t revoke_epoch{};

  friend bool operator==(const PersistedRevocationEntryV22&,
                         const PersistedRevocationEntryV22&) = default;
};

struct PersistedInodeExposureGenV22 {
  InodeId exposed_ino{};
  std::uint64_t max_exposed_generation{};
  std::uint64_t active_min_generation{};

  friend bool operator==(const PersistedInodeExposureGenV22&,
                         const PersistedInodeExposureGenV22&) = default;
};

// Replicated RocksDB cf_cluster_security Wave-6 state snapshot preserving
// 5-way key-role descriptors, node receipt bindings, revocations, per-scope
// authority_epoch fences, and cross-incarnation monotonic exposed_generation.
struct Wave6ClusterSecuritySnapshotV22 {
  Uuid cluster_uuid{};
  std::uint64_t global_min_epoch{};
  std::uint64_t last_applied_raft_index{};
  std::vector<ScopedKeyDescriptor> registered_keys{};
  std::vector<PersistedNodeReceiptBindingV22> node_receipt_bindings{};
  std::vector<PersistedRevocationEntryV22> revoked_keys{};
  std::vector<AuthorityScope> scope_epoch_watermarks{};
  std::vector<PersistedInodeExposureGenV22> inode_exposure_generations{};

  friend bool operator==(const Wave6ClusterSecuritySnapshotV22&,
                         const Wave6ClusterSecuritySnapshotV22&) = default;
};

[[nodiscard]] Result<Bytes> encode_wave6_cluster_security_snapshot(
    const Wave6ClusterSecuritySnapshotV22& snapshot);

[[nodiscard]] Result<Wave6ClusterSecuritySnapshotV22>
decode_wave6_cluster_security_snapshot(std::span<const Byte> encoded);

}  // namespace harnessfs::capability::w6
