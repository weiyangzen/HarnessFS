#include <harnessfs/capability/w6/scoped_session_security.hpp>

#include <harnessfs/platform/crypto/types.hpp>

#include <algorithm>
#include <limits>
#include <mutex>
#include <new>

namespace harnessfs::capability::w6 {
namespace {

inline constexpr std::size_t kMaxPersistedSecurityRecords = 65536U;
inline constexpr std::size_t kMaxSecuritySnapshotPayloadBytes = 8U * 1024U * 1024U;

template <class Arr>
bool is_zero_arr(const Arr& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

template <std::size_t N>
bool ct_eq(const std::array<Byte, N>& a, const std::array<Byte, N>& b) noexcept {
  return platform::crypto::constant_time_equal(std::span<const Byte>(a), std::span<const Byte>(b));
}

}  // namespace

Wave6AuthorityScopeKey make_scope_key(const AuthorityScope& scope) noexcept {
  return {scope.cluster_uuid, scope.cell_uuid, scope.authority_scope_id};
}

bool is_valid_wave6_scope(const AuthorityScope& scope) noexcept {
  return !is_zero_arr(scope.cluster_uuid) && !is_zero_arr(scope.cell_uuid) &&
         !is_zero_arr(scope.authority_scope_id) && scope.authority_epoch > 0ULL;
}

bool wave6_scope_identity_equal(const AuthorityScope& a, const AuthorityScope& b) noexcept {
  const bool c_ok = ct_eq(a.cluster_uuid, b.cluster_uuid);
  const bool cell_ok = ct_eq(a.cell_uuid, b.cell_uuid);
  const bool scope_ok = ct_eq(a.authority_scope_id, b.authority_scope_id);
  return c_ok && cell_ok && scope_ok;
}

Status Wave6ScopedSessionFenceManager::bind_session(
    const AuthorityScope& scope, const Uuid& principal_id,
    const session::StateMachine& session_sm, const session::SessionToken& token,
    session::Term term, std::uint64_t server_now_s) {
  if (!is_valid_wave6_scope(scope) || is_zero_arr(principal_id) ||
      token.client.nil() || token.fencing_epoch == 0ULL || term == 0ULL) {
    return Status::failure(PortErrc::invalid_argument, "invalid Wave-6 session binding arguments");
  }
  const auto sv = session_sm.session(token);
  if (!sv || sv.value.state != session::SessionState::active || server_now_s >= sv.value.expires_at) {
    return Status::failure(PortErrc::permission_denied, "underlying session inactive or expired");
  }
  if (term != session_sm.term()) {
    return Status::failure(PortErrc::stale_term, "session binding term mismatches active Raft term");
  }

  std::unique_lock lock(mu_);
  const auto sk = make_scope_key(scope);
  if (const auto it = min_epoch_by_scope_.find(sk); it != min_epoch_by_scope_.end()) {
    if (scope.authority_epoch < it->second) {
      return Status::failure(PortErrc::stale_epoch, "cannot bind session to fenced authority_epoch");
    }
  } else {
    min_epoch_by_scope_[sk] = scope.authority_epoch;
  }

  if (const auto existing = bound_sessions_.find(token); existing != bound_sessions_.end()) {
    if (existing->second.fenced) {
      return Status::failure(PortErrc::stale_epoch, "session token has already been fenced");
    }
    if (!wave6_scope_identity_equal(existing->second.bound_scope, scope) ||
        !ct_eq(existing->second.principal_id, principal_id)) {
      return Status::failure(PortErrc::conflict, "cannot rebind session token across scope or principal");
    }
  }

  bound_sessions_[token] = ScopedSessionFenceRecordV22{
      .session_token = token,
      .raft_term = term,
      .bound_scope = scope,
      .principal_id = principal_id,
      .expires_at_unix_s = sv.value.expires_at,
      .fenced = false};
  return Status::success();
}

Status Wave6ScopedSessionFenceManager::verify_session(
    const AuthorityScope& expected_scope, const Uuid& expected_principal,
    const session::StateMachine& session_sm, const session::SessionToken& token,
    session::Term term, std::uint64_t server_now_s) const {
  if (!is_valid_wave6_scope(expected_scope) || is_zero_arr(expected_principal)) {
    return Status::failure(PortErrc::invalid_argument, "invalid expected scope or principal");
  }
  const auto sv = session_sm.session(token);
  if (!sv || sv.value.state != session::SessionState::active || server_now_s >= sv.value.expires_at) {
    return Status::failure(PortErrc::stale_epoch, "underlying session fenced or expired");
  }
  if (term != session_sm.term()) {
    return Status::failure(PortErrc::stale_term, "session term stale against StateMachine");
  }

  std::shared_lock lock(mu_);
  const auto it = bound_sessions_.find(token);
  if (it == bound_sessions_.end()) {
    return Status::failure(PortErrc::unauthenticated, "session not bound to Wave-6 scope");
  }
  const auto& rec = it->second;
  if (rec.fenced || server_now_s >= rec.expires_at_unix_s) {
    return Status::failure(PortErrc::stale_epoch, "Wave-6 scoped session is fenced");
  }
  if (rec.raft_term != term) {
    return Status::failure(PortErrc::stale_term, "Wave-6 scoped session term mismatch");
  }
  if (!ct_eq(rec.principal_id, expected_principal) ||
      !wave6_scope_identity_equal(rec.bound_scope, expected_scope)) {
    return Status::failure(PortErrc::permission_denied, "cross-cell/scope/principal session replay denied");
  }

  std::uint64_t floor_epoch = expected_scope.authority_epoch;
  if (const auto floor_it = min_epoch_by_scope_.find(make_scope_key(expected_scope));
      floor_it != min_epoch_by_scope_.end()) {
    floor_epoch = std::max(floor_epoch, floor_it->second);
  }
  if (rec.bound_scope.authority_epoch < floor_epoch) {
    return Status::failure(PortErrc::stale_epoch, "Wave-6 session authority_epoch fenced");
  }
  return Status::success();
}

Status Wave6ScopedSessionFenceManager::advance_scope_epoch(const AuthorityScope& next_scope) {
  if (!is_valid_wave6_scope(next_scope)) {
    return Status::failure(PortErrc::invalid_argument, "invalid scope for epoch advance");
  }
  std::unique_lock lock(mu_);
  const auto sk = make_scope_key(next_scope);
  auto& cur = min_epoch_by_scope_[sk];
  if (next_scope.authority_epoch < cur) {
    return Status::failure(PortErrc::stale_epoch, "authority_epoch cannot regress");
  }
  cur = next_scope.authority_epoch;
  for (auto& [tok, rec] : bound_sessions_) {
    (void)tok;
    if (wave6_scope_identity_equal(rec.bound_scope, next_scope) &&
        rec.bound_scope.authority_epoch < cur) {
      rec.fenced = true;
    }
  }
  return Status::success();
}

std::size_t Wave6ScopedSessionFenceManager::fence_principal_sessions(const Uuid& principal_id) {
  std::unique_lock lock(mu_);
  std::size_t count = 0U;
  for (auto& [tok, rec] : bound_sessions_) {
    (void)tok;
    if (!rec.fenced && ct_eq(rec.principal_id, principal_id)) {
      rec.fenced = true;
      ++count;
    }
  }
  return count;
}

Status Wave6ScopedSessionFenceManager::fence_session(const session::SessionToken& token) {
  std::unique_lock lock(mu_);
  const auto it = bound_sessions_.find(token);
  if (it == bound_sessions_.end()) {
    return Status::failure(PortErrc::not_found, "session token not found");
  }
  it->second.fenced = true;
  return Status::success();
}

std::uint64_t Wave6ScopedSessionFenceManager::min_authority_epoch(
    const AuthorityScope& scope) const noexcept {
  std::shared_lock lock(mu_);
  const auto it = min_epoch_by_scope_.find(make_scope_key(scope));
  return it != min_epoch_by_scope_.end() ? it->second : 0ULL;
}

std::vector<AuthorityScope> Wave6ScopedSessionFenceManager::exported_scope_watermarks() const {
  std::shared_lock lock(mu_);
  std::vector<AuthorityScope> out;
  out.reserve(min_epoch_by_scope_.size());
  for (const auto& [sk, ep] : min_epoch_by_scope_) {
    out.push_back(AuthorityScope{sk.cluster_uuid, sk.cell_uuid, sk.authority_scope_id, ep});
  }
  return out;
}

Status Wave6ScopedSessionFenceManager::restore_scope_watermarks(
    std::span<const AuthorityScope> watermarks) {
  for (const auto& w : watermarks) {
    if (!is_valid_wave6_scope(w)) {
      return Status::failure(PortErrc::corrupt_data, "invalid persisted scope watermark");
    }
  }
  std::unique_lock lock(mu_);
  for (const auto& w : watermarks) {
    const auto sk = make_scope_key(w);
    auto& slot = min_epoch_by_scope_[sk];
    slot = std::max(slot, w.authority_epoch);
    for (auto& [tok, rec] : bound_sessions_) {
      (void)tok;
      if (wave6_scope_identity_equal(rec.bound_scope, w) && rec.bound_scope.authority_epoch < slot) {
        rec.fenced = true;
      }
    }
  }
  return Status::success();
}

void Wave6ScopedSessionFenceManager::clear() noexcept {
  std::unique_lock lock(mu_);
  min_epoch_by_scope_.clear();
  bound_sessions_.clear();
}

Result<Bytes> encode_wave6_cluster_security_snapshot(
    const Wave6ClusterSecuritySnapshotV22& s) {
  if (is_zero_arr(s.cluster_uuid) ||
      s.registered_keys.size() > kMaxPersistedSecurityRecords ||
      s.node_receipt_bindings.size() > kMaxPersistedSecurityRecords ||
      s.revoked_keys.size() > kMaxPersistedSecurityRecords ||
      s.scope_epoch_watermarks.size() > kMaxPersistedSecurityRecords ||
      s.inode_exposure_generations.size() > kMaxPersistedSecurityRecords) {
    return Result<Bytes>::failure(PortErrc::invalid_argument, "invalid cf_cluster_security snapshot bounds");
  }
  const std::size_t payload_bytes =
      16U + 8U + 8U + 5U * 4U +
      s.registered_keys.size() * (32U + 1U + 8U + 32U + 16U + 16U + 32U + 8U) +
      s.node_receipt_bindings.size() * (8U + 32U + 16U) +
      s.revoked_keys.size() * (32U + 8U) +
      s.scope_epoch_watermarks.size() * (16U + 16U + 32U + 8U) +
      s.inode_exposure_generations.size() * (8U + 8U + 8U);
  if (payload_bytes > kMaxSecuritySnapshotPayloadBytes) {
    return Result<Bytes>::failure(PortErrc::invalid_argument, "cf_cluster_security snapshot too large");
  }

  return Result<Bytes>::success(format::detail::encode_framed_with(
      kWave6ClusterSecurityMagic, kWave6ClusterSecurityVersion, payload_bytes,
      [&](format::Writer& w) {
        w.fixed(s.cluster_uuid);
        w.u64(s.global_min_epoch);
        w.u64(s.last_applied_raft_index);

        w.u32(static_cast<std::uint32_t>(s.registered_keys.size()));
        for (const auto& k : s.registered_keys) {
          w.fixed(k.key_id);
          w.u8(static_cast<Byte>(k.role));
          w.u64(k.key_epoch);
          w.fixed(k.public_key);
          w.fixed(k.scope.cluster_uuid);
          w.fixed(k.scope.cell_uuid);
          w.fixed(k.scope.authority_scope_id);
          w.u64(k.scope.authority_epoch);
        }

        w.u32(static_cast<std::uint32_t>(s.node_receipt_bindings.size()));
        for (const auto& b : s.node_receipt_bindings) {
          w.u64(b.signer_node_id);
          w.fixed(b.key_id);
          w.fixed(b.device_incarnation);
        }

        w.u32(static_cast<std::uint32_t>(s.revoked_keys.size()));
        for (const auto& rev : s.revoked_keys) {
          w.fixed(rev.key_id);
          w.u64(rev.revoke_epoch);
        }

        w.u32(static_cast<std::uint32_t>(s.scope_epoch_watermarks.size()));
        for (const auto& wm : s.scope_epoch_watermarks) {
          w.fixed(wm.cluster_uuid);
          w.fixed(wm.cell_uuid);
          w.fixed(wm.authority_scope_id);
          w.u64(wm.authority_epoch);
        }

        w.u32(static_cast<std::uint32_t>(s.inode_exposure_generations.size()));
        for (const auto& ig : s.inode_exposure_generations) {
          w.u64(ig.exposed_ino);
          w.u64(ig.max_exposed_generation);
          w.u64(ig.active_min_generation);
        }
      }));
}

Result<Wave6ClusterSecuritySnapshotV22> decode_wave6_cluster_security_snapshot(
    std::span<const Byte> encoded) {
  auto frame = format::detail::decode_frame(
      encoded, kWave6ClusterSecurityMagic, {2, 2, 2}, kMaxSecuritySnapshotPayloadBytes);
  if (!frame) {
    return Result<Wave6ClusterSecuritySnapshotV22>::failure(
        PortErrc::corrupt_data, "invalid HFCS v2.2 cf_cluster_security frame");
  }
  format::detail::Reader r(frame.value().payload);
  Wave6ClusterSecuritySnapshotV22 out{};
  std::uint32_t n_keys{}, n_bind{}, n_rev{}, n_wm{}, n_igen{};

  if (!r.fixed(out.cluster_uuid) || is_zero_arr(out.cluster_uuid) ||
      !r.u64(out.global_min_epoch) || !r.u64(out.last_applied_raft_index) ||
      !r.u32(n_keys) || n_keys > kMaxPersistedSecurityRecords) {
    return Result<Wave6ClusterSecuritySnapshotV22>::failure(
        PortErrc::corrupt_data, "corrupt HFCS v2.2 header");
  }
  out.registered_keys.reserve(n_keys);
  for (std::uint32_t i = 0; i != n_keys; ++i) {
    ScopedKeyDescriptor d{};
    Byte role_raw{};
    if (!r.fixed(d.key_id) || !r.u8(role_raw) || !r.u64(d.key_epoch) ||
        !r.fixed(d.public_key) || !r.fixed(d.scope.cluster_uuid) ||
        !r.fixed(d.scope.cell_uuid) || !r.fixed(d.scope.authority_scope_id) ||
        !r.u64(d.scope.authority_epoch)) {
      return Result<Wave6ClusterSecuritySnapshotV22>::failure(
          PortErrc::corrupt_data, "truncated HFCS v2.2 key descriptor");
    }
    d.role = static_cast<KeyRole>(role_raw);
    if (!platform::ports::is_valid_key_role(d.role)) {
      return Result<Wave6ClusterSecuritySnapshotV22>::failure(
          PortErrc::corrupt_data, "invalid key role in HFCS v2.2 snapshot");
    }
    out.registered_keys.push_back(d);
  }

  if (!r.u32(n_bind) || n_bind > kMaxPersistedSecurityRecords) {
    return Result<Wave6ClusterSecuritySnapshotV22>::failure(
        PortErrc::corrupt_data, "corrupt HFCS v2.2 receipt binding count");
  }
  out.node_receipt_bindings.reserve(n_bind);
  for (std::uint32_t i = 0; i != n_bind; ++i) {
    PersistedNodeReceiptBindingV22 b{};
    if (!r.u64(b.signer_node_id) || !r.fixed(b.key_id) || !r.fixed(b.device_incarnation)) {
      return Result<Wave6ClusterSecuritySnapshotV22>::failure(
          PortErrc::corrupt_data, "truncated HFCS v2.2 receipt binding");
    }
    out.node_receipt_bindings.push_back(b);
  }

  if (!r.u32(n_rev) || n_rev > kMaxPersistedSecurityRecords) {
    return Result<Wave6ClusterSecuritySnapshotV22>::failure(
        PortErrc::corrupt_data, "corrupt HFCS v2.2 revocation count");
  }
  out.revoked_keys.reserve(n_rev);
  for (std::uint32_t i = 0; i != n_rev; ++i) {
    PersistedRevocationEntryV22 rev{};
    if (!r.fixed(rev.key_id) || !r.u64(rev.revoke_epoch) || rev.revoke_epoch == 0ULL) {
      return Result<Wave6ClusterSecuritySnapshotV22>::failure(
          PortErrc::corrupt_data, "invalid HFCS v2.2 revocation entry");
    }
    out.revoked_keys.push_back(rev);
  }

  if (!r.u32(n_wm) || n_wm > kMaxPersistedSecurityRecords) {
    return Result<Wave6ClusterSecuritySnapshotV22>::failure(
        PortErrc::corrupt_data, "corrupt HFCS v2.2 watermark count");
  }
  out.scope_epoch_watermarks.reserve(n_wm);
  for (std::uint32_t i = 0; i != n_wm; ++i) {
    AuthorityScope wm{};
    if (!r.fixed(wm.cluster_uuid) || !r.fixed(wm.cell_uuid) ||
        !r.fixed(wm.authority_scope_id) || !r.u64(wm.authority_epoch) ||
        !is_valid_wave6_scope(wm)) {
      return Result<Wave6ClusterSecuritySnapshotV22>::failure(
          PortErrc::corrupt_data, "invalid HFCS v2.2 scope watermark");
    }
    out.scope_epoch_watermarks.push_back(wm);
  }

  if (!r.u32(n_igen) || n_igen > kMaxPersistedSecurityRecords) {
    return Result<Wave6ClusterSecuritySnapshotV22>::failure(
        PortErrc::corrupt_data, "corrupt HFCS v2.2 inode generation count");
  }
  out.inode_exposure_generations.reserve(n_igen);
  for (std::uint32_t i = 0; i != n_igen; ++i) {
    PersistedInodeExposureGenV22 ig{};
    if (!r.u64(ig.exposed_ino) || !r.u64(ig.max_exposed_generation) ||
        !r.u64(ig.active_min_generation) || ig.exposed_ino == 0ULL ||
        ig.max_exposed_generation == 0ULL ||
        ig.active_min_generation > ig.max_exposed_generation) {
      return Result<Wave6ClusterSecuritySnapshotV22>::failure(
          PortErrc::corrupt_data, "invalid HFCS v2.2 inode exposure generation");
    }
    out.inode_exposure_generations.push_back(ig);
  }

  if (r.remaining() != 0U) {
    return Result<Wave6ClusterSecuritySnapshotV22>::failure(
        PortErrc::corrupt_data, "trailing bytes in HFCS v2.2 snapshot");
  }
  return Result<Wave6ClusterSecuritySnapshotV22>::success(std::move(out));
}

}  // namespace harnessfs::capability::w6
