#include <harnessfs/capability/w6/wave6_security.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <algorithm>
#include <functional>
#include <limits>
#include <mutex>
#include <new>
#include <set>
#include <string>

namespace harnessfs::capability::w6 {
namespace {

inline constexpr std::string_view kRoleVoterDomain = format::w6::domain_tag("HFS-ROLE-CONSENSUS-VOTER-v2.2");
inline constexpr std::string_view kRoleIssuerDomain = format::w6::domain_tag("HFS-ROLE-CAPABILITY-ISSUER-v2.2");
inline constexpr std::string_view kRoleReceiptDomain = format::w6::domain_tag("HFS-ROLE-NODE-RECEIPT-v2.2");
inline constexpr std::string_view kRoleMtlsDomain = format::w6::domain_tag("HFS-ROLE-MTLS-TRANSPORT-v2.2");
inline constexpr std::string_view kRoleDevCiDomain = format::w6::domain_tag("HFS-ROLE-DEVELOPER-CI-v2.2");
inline constexpr std::string_view kVoterConfigDomain = format::w6::domain_tag("HFS-VOTER-CFG-v2.2");
inline constexpr std::string_view kScopedHandleDomain = format::w6::domain_tag("HFS-FH-SCOPE-v2.2");
inline constexpr std::string_view kCiLeaseDomain = format::w6::domain_tag("HFS-CI-LEASE-v2.2");
inline constexpr std::string_view kSshSigMagic{"SSHSIG", 6};
inline constexpr std::string_view kSshEd25519Alg{"ssh-ed25519"};
inline constexpr std::string_view kSshSha256Alg{"sha256"};

template <class Arr>
bool is_zero(const Arr& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

template <std::size_t N>
bool ct_eq(const std::array<Byte, N>& a, const std::array<Byte, N>& b) noexcept {
  return platform::crypto::constant_time_equal(std::span<const Byte>(a), std::span<const Byte>(b));
}

void write_be32(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<Byte>((v >> 24U) & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 16U) & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<Byte>(v & 0xFFU));
}

void write_ssh_str(Bytes& out, std::span<const Byte> s) {
  write_be32(out, static_cast<std::uint32_t>(s.size()));
  out.insert(out.end(), s.begin(), s.end());
}

void write_ssh_str(Bytes& out, std::string_view sv) {
  write_ssh_str(out, platform::crypto::as_bytes(sv));
}

bool read_be32(std::span<const Byte> in, std::size_t& off, std::uint32_t& v) noexcept {
  if (in.size() - off < 4U) return false;
  v = (static_cast<std::uint32_t>(in[off]) << 24U) | (static_cast<std::uint32_t>(in[off + 1U]) << 16U) |
      (static_cast<std::uint32_t>(in[off + 2U]) << 8U) | static_cast<std::uint32_t>(in[off + 3U]);
  off += 4U;
  return true;
}

bool read_ssh_str(std::span<const Byte> in, std::size_t& off, std::span<const Byte>& out) noexcept {
  std::uint32_t len = 0;
  if (!read_be32(in, off, len) || in.size() - off < len) return false;
  out = in.subspan(off, len);
  off += len;
  return true;
}

Bytes build_sshsig_preimage(const Digest256& msg_sha256) {
  Bytes pre;
  pre.reserve(128U);
  pre.insert(pre.end(), reinterpret_cast<const Byte*>(kSshSigMagic.data()),
             reinterpret_cast<const Byte*>(kSshSigMagic.data()) + kSshSigMagic.size());
  write_ssh_str(pre, format::w6::kHfevSshSigNamespace);
  write_ssh_str(pre, std::string_view{});
  write_ssh_str(pre, kSshSha256Alg);
  write_ssh_str(pre, std::span<const Byte>(msg_sha256));
  return pre;
}

bool verify_sshsig_ed25519_envelope(std::span<const Byte> sig_envelope, const Digest256& hfev_sig_digest,
                                    const Ed25519PublicKey& expected_pk) noexcept {
  if (sig_envelope.size() < 10U || sig_envelope.size() > format::w6::kMaxHfevSignatureBytes) return false;
  if (!platform::crypto::constant_time_equal(sig_envelope.first(6U), platform::crypto::as_bytes(kSshSigMagic)))
    return false;
  std::size_t off = 6U;
  std::uint32_t ver = 0;
  std::span<const Byte> pk_blob, ns, reserved, hash_alg, sig_blob;
  if (!read_be32(sig_envelope, off, ver) || ver != 1U || !read_ssh_str(sig_envelope, off, pk_blob) ||
      !read_ssh_str(sig_envelope, off, ns) || !read_ssh_str(sig_envelope, off, reserved) ||
      !read_ssh_str(sig_envelope, off, hash_alg) || !read_ssh_str(sig_envelope, off, sig_blob) ||
      off != sig_envelope.size())
    return false;
  if (!reserved.empty() ||
      !platform::crypto::constant_time_equal(ns, platform::crypto::as_bytes(format::w6::kHfevSshSigNamespace)) ||
      !platform::crypto::constant_time_equal(hash_alg, platform::crypto::as_bytes(kSshSha256Alg)))
    return false;

  std::size_t pk_off = 0, sig_off = 0;
  std::span<const Byte> pk_type, pk_raw, sig_type, sig_raw;
  if (!read_ssh_str(pk_blob, pk_off, pk_type) || !read_ssh_str(pk_blob, pk_off, pk_raw) || pk_off != pk_blob.size() ||
      pk_raw.size() != 32U || !platform::crypto::constant_time_equal(pk_type, platform::crypto::as_bytes(kSshEd25519Alg)) ||
      !platform::crypto::constant_time_equal(pk_raw, std::span<const Byte>(expected_pk)))
    return false;
  if (!read_ssh_str(sig_blob, sig_off, sig_type) || !read_ssh_str(sig_blob, sig_off, sig_raw) ||
      sig_off != sig_blob.size() || sig_raw.size() != 64U ||
      !platform::crypto::constant_time_equal(sig_type, platform::crypto::as_bytes(kSshEd25519Alg)))
    return false;

  const auto msg_sha = platform::crypto::sha256(std::span<const Byte>(hfev_sig_digest));
  if (!msg_sha) return false;
  Signature512 raw_sig{};
  std::copy_n(sig_raw.begin(), 64U, raw_sig.begin());
  if (is_zero(raw_sig)) return false;
  const Bytes pre = build_sshsig_preimage(msg_sha.value());
  return platform::crypto::ed25519_verify(expected_pk, std::span<const Byte>(pre), raw_sig);
}

Digest256 compute_scoped_handle_binding(const AuthorityScope& scope) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kScopedHandleDomain);
  h.update(scope.cluster_uuid); h.update(scope.cell_uuid); h.update(scope.authority_scope_id);
  h.update_le64(scope.authority_epoch);
  return h.finalize();
}

Digest256 compute_role_attestation_digest(KeyRole role, const AuthorityScope& scope, const Digest256& key_id,
                                          KeyEpoch key_epoch, std::span<const Byte> payload) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(role_signing_domain_tag(role));
  h.update(scope.cluster_uuid); h.update(scope.cell_uuid); h.update(scope.authority_scope_id);
  h.update_le64(scope.authority_epoch); h.update(key_id); h.update_le64(key_epoch);
  h.update_le64(payload.size()); h.update(payload);
  return h.finalize();
}

Result<Digest256> compute_ci_lease_signing_digest(const CiRunnerLeaseGrantV22& g, const Digest256& issuer_id,
                                                  KeyEpoch issuer_key_epoch) noexcept {
  if (!is_valid_wave6_scope(g.scope) || is_zero(g.repository_id) || is_zero(g.job_id) || g.attempt == 0U ||
      is_zero(g.candidate_commit) || is_zero(g.candidate_tree) || is_zero(g.pipeline_digest) ||
      is_zero(g.policy_root) || is_zero(g.lease_id) || is_zero(g.runner_actor_key_id) || is_zero(issuer_id) ||
      issuer_key_epoch == 0ULL || g.issued_at_s == 0ULL || g.expires_at_s <= g.issued_at_s ||
      (g.expires_at_s - g.issued_at_s) > 3600ULL)
    return Result<Digest256>::failure(PortErrc::invalid_argument, "invalid CiRunnerLeaseGrantV22 fields");
  platform::crypto::Blake3Hasher h;
  h.update(kCiLeaseDomain);
  h.update(g.scope.cluster_uuid); h.update(g.scope.cell_uuid); h.update(g.scope.authority_scope_id);
  h.update_le64(g.scope.authority_epoch); h.update(g.repository_id); h.update(g.job_id); h.update_le32(g.attempt);
  h.update(g.candidate_commit); h.update(g.candidate_tree); h.update(g.pipeline_digest); h.update(g.policy_root);
  h.update_le64(g.train_gen); h.update(g.lease_id); h.update(g.runner_actor_key_id);
  h.update_le64(g.issued_at_s); h.update_le64(g.expires_at_s); h.update(issuer_id); h.update_le64(issuer_key_epoch);
  return Result<Digest256>::success(h.finalize());
}

std::optional<CapabilityOperation> map_token_operation(token::Operation op) noexcept {
  switch (op) {
    case token::Operation::lookup:
    case token::Operation::enumerate_directory:
    case token::Operation::read_attributes: return CapabilityOperation::read_metadata;
    case token::Operation::read_data: return CapabilityOperation::read_data;
    case token::Operation::mutate_directory: return CapabilityOperation::write_metadata;
    case token::Operation::mutate_file: return CapabilityOperation::write_data;
    case token::Operation::store_extent: return CapabilityOperation::stage_shard;
    case token::Operation::repair_extent: return CapabilityOperation::seal_shard;
    case token::Operation::remove_extent: return CapabilityOperation::erase_gc;
  }
  return std::nullopt;
}

PortErrc map_cluster_errc(platform::cluster::ClusterErrc code) noexcept {
  using CE = platform::cluster::ClusterErrc;
  switch (code) {
    case CE::none: return PortErrc::none;
    case CE::invalid_argument: return PortErrc::invalid_argument;
    case CE::stale_epoch: return PortErrc::stale_epoch;
    case CE::stale_handle: return PortErrc::permission_denied;
    case CE::unauthenticated: return PortErrc::unauthenticated;
    case CE::overflow: return PortErrc::no_space;
    case CE::conflict: return PortErrc::conflict;
    default: return PortErrc::unavailable;
  }
}

}  // namespace

std::string_view role_signing_domain_tag(KeyRole role) noexcept {
  switch (role) {
    case KeyRole::consensus_voter: return kRoleVoterDomain;
    case KeyRole::capability_issuer: return kRoleIssuerDomain;
    case KeyRole::node_receipt: return kRoleReceiptDomain;
    case KeyRole::mtls_transport: return kRoleMtlsDomain;
    case KeyRole::developer_ci: return kRoleDevCiDomain;
  }
  return {};
}

Result<Digest256> compute_certified_voter_config_digest_v22(
    const AuthorityScope& scope, std::uint64_t config_epoch, std::span<const format::QuorumVoterKey> voters) {
  if (is_zero(scope.cluster_uuid) || config_epoch == 0ULL || voters.empty())
    return Result<Digest256>::failure(PortErrc::invalid_argument, "invalid certified voter config");
  platform::crypto::Blake3Hasher h;
  h.update(kVoterConfigDomain);
  h.update(scope.cluster_uuid); h.update(scope.cell_uuid); h.update(scope.authority_scope_id);
  h.update_le64(config_epoch); h.update_le32(static_cast<std::uint32_t>(voters.size()));
  for (std::size_t i = 0; i != voters.size(); ++i) {
    const auto& v = voters[i];
    if (v.node_id == 0ULL || v.key_epoch == 0ULL || is_zero(v.public_key))
      return Result<Digest256>::failure(PortErrc::invalid_argument, "invalid voter entry");
    for (std::size_t j = 0; j != i; ++j)
      if (voters[j].node_id == v.node_id || ct_eq(voters[j].public_key, v.public_key))
        return Result<Digest256>::failure(PortErrc::conflict, "duplicate voter node_id or public_key");
    h.update_le64(v.node_id); h.update_le64(v.key_epoch); h.update(v.public_key);
  }
  return Result<Digest256>::success(h.finalize());
}

Result<format::w6::CollabEventV21> sign_hfev_sshsig_v21(
    format::w6::CollabEventUnsignedV21 body, std::span<const Byte, 32> ed25519_seed) {
  const auto kp = platform::crypto::ed25519_from_seed(ed25519_seed);
  if (!kp) return Result<format::w6::CollabEventV21>::failure(PortErrc::invalid_argument, "bad Ed25519 seed");
  const auto sig_digest = format::w6::compute_hfev_signing_digest_v22(body, format::w6::HfevSigAlg::ssh_ed25519_sshsig);
  if (!sig_digest)
    return Result<format::w6::CollabEventV21>::failure(PortErrc::invalid_argument, "bad HFEV unsigned body");
  const auto msg_sha = platform::crypto::sha256(std::span<const Byte>(sig_digest.value()));
  if (!msg_sha) return Result<format::w6::CollabEventV21>::failure(PortErrc::internal_error, "SHA-256 failed");

  const Bytes pre = build_sshsig_preimage(msg_sha.value());
  const auto raw_sig = platform::crypto::ed25519_sign(ed25519_seed, std::span<const Byte>(pre));
  if (!raw_sig) return Result<format::w6::CollabEventV21>::failure(PortErrc::internal_error, "Ed25519 sign failed");

  Bytes pk_blob, sig_blob, env;
  write_ssh_str(pk_blob, kSshEd25519Alg);
  write_ssh_str(pk_blob, std::span<const Byte>(kp.value().public_key));
  write_ssh_str(sig_blob, kSshEd25519Alg);
  write_ssh_str(sig_blob, std::span<const Byte>(raw_sig.value()));

  env.insert(env.end(), reinterpret_cast<const Byte*>(kSshSigMagic.data()),
             reinterpret_cast<const Byte*>(kSshSigMagic.data()) + kSshSigMagic.size());
  write_be32(env, 1U);
  write_ssh_str(env, pk_blob);
  write_ssh_str(env, format::w6::kHfevSshSigNamespace);
  write_ssh_str(env, std::string_view{});
  write_ssh_str(env, kSshSha256Alg);
  write_ssh_str(env, sig_blob);

  format::w6::CollabEventV21 ev;
  ev.body = std::move(body);
  ev.sig_alg = format::w6::HfevSigAlg::ssh_ed25519_sshsig;
  ev.signature = std::move(env);
  return Result<format::w6::CollabEventV21>::success(std::move(ev));
}

std::size_t Wave6SecurityEngine::DigestHash::operator()(const Digest256& d) const noexcept {
  return std::hash<std::string_view>{}(std::string_view(reinterpret_cast<const char*>(d.data()), d.size()));
}

std::size_t Wave6SecurityEngine::UuidHash::operator()(const Uuid& u) const noexcept {
  return std::hash<std::string_view>{}(std::string_view(reinterpret_cast<const char*>(u.data()), u.size()));
}

Wave6SecurityEngine::Wave6SecurityEngine(token::Policy policy, token::ReplayLedgerConfig replay_config)
    : policy_(policy), replay_ledger_(replay_config) {}

Result<std::unique_ptr<Wave6SecurityEngine>> Wave6SecurityEngine::open_with_wal(
    const std::filesystem::path& wal_dir, token::Policy policy, token::ReplayLedgerConfig replay_config) {
  auto wal = token::WalRevocationLog::open(wal_dir);
  if (!wal) return Result<std::unique_ptr<Wave6SecurityEngine>>::failure(wal.error());
  auto eng = std::make_unique<Wave6SecurityEngine>(policy, replay_config);
  eng->wal_revocations_ = std::move(wal).value();
  eng->global_min_epoch_ = eng->wal_revocations_->min_cluster_epoch();
  for (const auto& [id, epoch] : eng->wal_revocations_->revoked_issuers()) {
    eng->revoked_keys_[id] = epoch;
  }
  return Result<std::unique_ptr<Wave6SecurityEngine>>::success(std::move(eng));
}

Status Wave6SecurityEngine::initialize_handle_keyring(
    const Uuid& cluster_id, KeyEpoch key_epoch, std::span<const Byte> master_key) noexcept {
  const auto st = handle_keyring_.set_initial_key(cluster_id, key_epoch, master_key);
  return st.ok() ? Status::success() : Status::failure(map_cluster_errc(st.error().code), "keyring init failed");
}

Status Wave6SecurityEngine::rotate_handle_key(
    KeyEpoch new_key_epoch, std::span<const Byte> new_master_key) noexcept {
  const auto st = handle_keyring_.rotate_key(new_key_epoch, new_master_key);
  return st.ok() ? Status::success() : Status::failure(map_cluster_errc(st.error().code), "keyring rotate failed");
}

Status Wave6SecurityEngine::retire_previous_handle_key() noexcept {
  const auto st = handle_keyring_.retire_previous_key();
  return st.ok() ? Status::success() : Status::failure(map_cluster_errc(st.error().code), "keyring retire failed");
}

Result<std::uint64_t> Wave6SecurityEngine::allocate_next_exposed_generation(InodeId exposed_ino) {
  if (exposed_ino == 0ULL)
    return Result<std::uint64_t>::failure(PortErrc::invalid_argument, "exposed_ino must be non-zero");
  std::unique_lock lock(mu_);
  auto& slot = inode_gen_by_ino_[exposed_ino];
  if (slot.max_minted_gen >= std::numeric_limits<std::uint64_t>::max() - 1ULL)
    return Result<std::uint64_t>::failure(PortErrc::no_space, "exposed_generation UINT64_MAX ceiling exhausted");
  const auto next = platform::cluster::MonotonicExposureGen::next(slot.max_minted_gen);
  if (!next || next.value() == std::numeric_limits<std::uint64_t>::max())
    return Result<std::uint64_t>::failure(PortErrc::no_space, "exposed_generation UINT64_MAX ceiling exhausted");
  slot.max_minted_gen = next.value();
  slot.active_min_gen = next.value();
  return Result<std::uint64_t>::success(next.value());
}

std::uint64_t Wave6SecurityEngine::effective_min_epoch_locked(const AuthorityScope& scope) const noexcept {
  return std::max(global_min_epoch_, session_fences_.min_authority_epoch(scope));
}

Status Wave6SecurityEngine::register_key_role(const ScopedKeyDescriptor& descriptor) {
  std::unique_lock lock(mu_);
  if (revoked_keys_.contains(descriptor.key_id))
    return Status::failure(PortErrc::revoked_key, "key_id was previously revoked");
  if (const auto pk_it = key_id_by_pubkey_.find(descriptor.public_key);
      pk_it != key_id_by_pubkey_.end() && revoked_keys_.contains(pk_it->second))
    return Status::failure(PortErrc::revoked_key, "public key was previously revoked");
  if (const auto st = registry_.register_key(descriptor); !st.ok()) return st;
  keys_by_id_[descriptor.key_id] = descriptor;
  key_id_by_pubkey_[descriptor.public_key] = descriptor.key_id;
  return Status::success();
}

Status Wave6SecurityEngine::register_node_receipt_signer(const NodeReceiptSignerBindingV22& binding) {
  if (binding.descriptor.role != KeyRole::node_receipt)
    return Status::failure(PortErrc::key_role_violation, "node receipt binding requires KeyRole::node_receipt");
  if (!is_valid_wave6_scope(binding.descriptor.scope) || binding.signer_node_id == 0ULL ||
      is_zero(binding.device_incarnation))
    return Status::failure(PortErrc::invalid_argument, "invalid NodeReceiptSignerBindingV22");
  if (const auto st = register_key_role(binding.descriptor); !st.ok()) return st;
  std::unique_lock lock(mu_);
  if (const auto it = node_receipt_by_node_id_.find(binding.signer_node_id); it != node_receipt_by_node_id_.end()) {
    if (!ct_eq(it->second.descriptor.key_id, binding.descriptor.key_id) &&
        !revoked_keys_.contains(it->second.descriptor.key_id)) {
      // Allow rotation on advancing key_epoch within the same cell/cluster.
      if (!wave6_scope_identity_equal(it->second.descriptor.scope, binding.descriptor.scope) ||
          binding.descriptor.key_epoch <= it->second.descriptor.key_epoch)
        return Status::failure(PortErrc::conflict, "conflicting active node_receipt binding for signer_node_id");
    }
  }
  node_receipt_by_node_id_[binding.signer_node_id] = binding;
  return Status::success();
}

Status Wave6SecurityEngine::configure_local_product_receipt_signer(
    const NodeReceiptSignerBindingV22& binding, platform::crypto::FixedSecret<32> seed) {
  if (is_zero(seed.view())) return Status::failure(PortErrc::invalid_argument, "zero receipt signing seed");
  const auto derived = platform::crypto::ed25519_from_seed(seed);
  if (!derived || !ct_eq(derived.value().public_key, binding.descriptor.public_key))
    return Status::failure(PortErrc::invalid_argument, "receipt seed mismatches descriptor public_key");
  if (const auto st = register_node_receipt_signer(binding); !st.ok()) return st;
  std::unique_lock lock(mu_);
  local_product_receipt_binding_ = binding;
  local_product_receipt_seed_ = std::move(seed);
  has_local_product_receipt_signer_ = true;
  return Status::success();
}

Status Wave6SecurityEngine::configure_local_v2_receipt_signer(
    const ScopedKeyDescriptor& descriptor, platform::crypto::FixedSecret<32> seed) {
  if (descriptor.role != KeyRole::node_receipt)
    return Status::failure(PortErrc::key_role_violation, "v2 receipt signer requires KeyRole::node_receipt");
  if (is_zero(seed.view())) return Status::failure(PortErrc::invalid_argument, "zero receipt signing seed");
  const auto derived = platform::crypto::ed25519_from_seed(seed);
  if (!derived || !ct_eq(derived.value().public_key, descriptor.public_key))
    return Status::failure(PortErrc::invalid_argument, "v2 receipt seed mismatches descriptor public_key");
  if (const auto st = register_key_role(descriptor); !st.ok()) return st;
  std::unique_lock lock(mu_);
  local_v2_receipt_desc_ = descriptor;
  local_v2_receipt_seed_ = std::move(seed);
  has_local_v2_receipt_signer_ = true;
  return Status::success();
}

Status Wave6SecurityEngine::configure_local_ci_lease_issuer(
    const ScopedKeyDescriptor& descriptor, platform::crypto::FixedSecret<32> seed) {
  if (descriptor.role != KeyRole::capability_issuer)
    return Status::failure(PortErrc::key_role_violation, "CI lease issuer requires KeyRole::capability_issuer");
  if (!is_valid_wave6_scope(descriptor.scope) || is_zero(seed.view()))
    return Status::failure(PortErrc::invalid_argument, "invalid CI lease issuer scope or seed");
  const auto derived = platform::crypto::ed25519_from_seed(seed);
  if (!derived || !ct_eq(derived.value().public_key, descriptor.public_key))
    return Status::failure(PortErrc::invalid_argument, "CI lease issuer seed mismatches public_key");
  if (const auto st = register_key_role(descriptor); !st.ok()) return st;
  std::unique_lock lock(mu_);
  local_ci_lease_issuer_desc_ = descriptor;
  local_ci_lease_issuer_seed_ = std::move(seed);
  has_local_ci_lease_issuer_ = true;
  return Status::success();
}

Status Wave6SecurityEngine::register_product_geometry(const format::w6::ProductRaidGeometryV22& geometry) {
  const auto gid = format::w6::compute_hfpr_geometry_id(geometry);
  if (!gid) return Status::failure(PortErrc::invalid_argument, "invalid HFPR v2.2 geometry");
  std::unique_lock lock(mu_);
  geometries_by_id_[gid.value()] = geometry;
  return Status::success();
}

Status Wave6SecurityEngine::advance_authority_epoch(const AuthorityScope& next_scope) {
  return session_fences_.advance_scope_epoch(next_scope);
}

std::uint64_t Wave6SecurityEngine::min_authority_epoch(const AuthorityScope& scope) const noexcept {
  std::shared_lock lock(mu_);
  return effective_min_epoch_locked(scope);
}

Status Wave6SecurityEngine::bind_scoped_session(
    const AuthorityScope& scope, const Uuid& principal_id, const session::StateMachine& session_sm,
    const session::SessionToken& session_token, session::Term term, std::uint64_t server_now_s) {
  std::shared_lock lock(mu_);
  if (scope.authority_epoch < effective_min_epoch_locked(scope))
    return Status::failure(PortErrc::stale_epoch, "session scope below global/cell epoch floor");
  return session_fences_.bind_session(scope, principal_id, session_sm, session_token, term, server_now_s);
}

Status Wave6SecurityEngine::revoke_issuer(const Digest256& issuer_id, std::uint64_t revoke_epoch) {
  if (is_zero(issuer_id) || revoke_epoch == 0ULL)
    return Status::failure(PortErrc::invalid_argument, "invalid key_id or revoke_epoch");
  std::unique_lock lock(mu_);
  if (wal_revocations_) {
    if (const auto st = wal_revocations_->record_revocation(issuer_id, revoke_epoch); !st.ok()) return st;
  }
  auto& slot = revoked_keys_[issuer_id];
  slot = std::max(slot, revoke_epoch);
  global_min_epoch_ = std::max(global_min_epoch_, revoke_epoch);
  const auto reg_st = registry_.revoke_key(issuer_id);
  if (!reg_st.ok() && reg_st.error().code != PortErrc::not_found && reg_st.error().code != PortErrc::revoked_key)
    return reg_st;
  return Status::success();
}

Status Wave6SecurityEngine::apply_committed_hfsc_revoke(
    const format::RaftCommandV2& cmd, std::uint64_t commit_index, std::uint64_t term,
    std::uint64_t durable_commit_index, security::ca::StateMachine* ca_sm) {
  if (commit_index == 0ULL || term == 0ULL || commit_index > durable_commit_index)
    return Status::failure(PortErrc::invalid_argument, "invalid or uncommitted HFSC 24 revoke");
  const auto parsed = token::parse_hfsc_revoke_command(cmd);
  if (parsed.kind == token::HfscRevokeKind::invalid)
    return Status::failure(PortErrc::invalid_argument, "malformed HFSC 24 payload");
  if (ca_sm != nullptr) {
    const auto st = ca_sm->apply_committed(cmd, commit_index, term, durable_commit_index);
    if (!st) return Status::failure(PortErrc::conflict, std::string(security::ca::to_string(st.code)));
  }
  if (parsed.kind == token::HfscRevokeKind::revoke_serial) return Status::success();
  return revoke_issuer(parsed.issuer_id, commit_index);
}

Status Wave6SecurityEngine::verify_key_role_isolation(
    const Digest256& key_id, KeyRole required_role, const AuthorityScope& expected_scope) const {
  if (!platform::ports::is_valid_key_role(required_role) || is_zero(key_id) ||
      is_zero(expected_scope.cluster_uuid))
    return Status::failure(PortErrc::invalid_argument, "invalid key_id, required_role, or expected_scope");
  std::shared_lock lock(mu_);
  if (revoked_keys_.contains(key_id))
    return Status::failure(PortErrc::revoked_key, "key_id has been revoked");
  const auto role_st = registry_.verify_role(key_id, required_role);
  if (!role_st.ok()) return role_st;
  const auto it = keys_by_id_.find(key_id);
  if (it == keys_by_id_.end())
    return Status::failure(PortErrc::not_found, "key_id descriptor not found");
  const auto& desc = it->second;
  if (const auto pk_st = registry_.verify_public_key_role(desc.public_key, required_role); !pk_st.ok())
    return pk_st;
  if (!ct_eq(desc.scope.cluster_uuid, expected_scope.cluster_uuid) ||
      (!is_zero(expected_scope.cell_uuid) && !ct_eq(desc.scope.cell_uuid, expected_scope.cell_uuid)) ||
      (!is_zero(expected_scope.authority_scope_id) &&
       !ct_eq(desc.scope.authority_scope_id, expected_scope.authority_scope_id)))
    return Status::failure(PortErrc::permission_denied, "key AuthorityScope mismatch");
  if (expected_scope.authority_epoch < desc.scope.authority_epoch ||
      expected_scope.authority_epoch < effective_min_epoch_locked(expected_scope))
    return Status::failure(PortErrc::stale_epoch, "authority_epoch fenced");
  return Status::success();
}

Result<Signature512> Wave6SecurityEngine::sign_role_bound_attestation(
    const Digest256& key_id, KeyRole required_role, const AuthorityScope& scope,
    std::span<const Byte, 32> seed, std::span<const Byte> payload) const {
  if (const auto st = verify_key_role_isolation(key_id, required_role, scope); !st.ok())
    return Result<Signature512>::failure(st.error());
  ScopedKeyDescriptor desc{};
  {
    std::shared_lock lock(mu_);
    desc = keys_by_id_.at(key_id);
  }
  const auto kp = platform::crypto::ed25519_from_seed(seed);
  if (!kp || !ct_eq(kp.value().public_key, desc.public_key))
    return Result<Signature512>::failure(PortErrc::key_role_violation, "seed mismatches registered role key");
  const Digest256 dig = compute_role_attestation_digest(required_role, scope, key_id, desc.key_epoch, payload);
  const auto sig = platform::crypto::ed25519_sign(seed, std::span<const Byte>(dig));
  return sig ? Result<Signature512>::success(sig.value())
             : Result<Signature512>::failure(PortErrc::internal_error, "Ed25519 sign failed");
}

Status Wave6SecurityEngine::verify_role_bound_attestation(
    const Digest256& key_id, KeyRole required_role, const AuthorityScope& expected_scope,
    std::span<const Byte> payload, const Signature512& signature) const {
  if (is_zero(signature)) return Status::failure(PortErrc::unauthenticated, "empty attestation signature");
  if (const auto st = verify_key_role_isolation(key_id, required_role, expected_scope); !st.ok()) return st;
  ScopedKeyDescriptor desc{};
  {
    std::shared_lock lock(mu_);
    desc = keys_by_id_.at(key_id);
  }
  const Digest256 dig =
      compute_role_attestation_digest(required_role, expected_scope, key_id, desc.key_epoch, payload);
  return platform::crypto::ed25519_verify(desc.public_key, std::span<const Byte>(dig), signature)
             ? Status::success()
             : Status::failure(PortErrc::unauthenticated, "role-bound attestation signature mismatch");
}

Result<token::VerifiedCapability> Wave6SecurityEngine::verify_capability_decoded(
    std::span<const Byte> token_bytes, std::uint64_t now_s, const AuthorityScope& expected_scope) const {
  using Res = Result<token::VerifiedCapability>;
  if (!is_valid_wave6_scope(expected_scope))
    return Res::failure(PortErrc::invalid_argument, "Wave-6 verify_capability requires full cell/scope/epoch");
  if (token_bytes.size() != token::kEncodedSize)
    return Res::failure(PortErrc::unauthenticated, "invalid HFCT v2 capability size");

  const std::span<const std::byte> byte_span{
      reinterpret_cast<const std::byte*>(token_bytes.data()), token_bytes.size()};
  token::Ed25519Signature sig{};
  auto decoded = token::decode_token_v2(byte_span, sig);
  if (!decoded) return Res::failure(PortErrc::unauthenticated, "malformed HFCT v2 token");
  const auto& cap = *decoded;

  ScopedKeyDescriptor issuer_desc{};
  std::uint64_t min_ep = 0ULL;
  {
    std::shared_lock lock(mu_);
    if (revoked_keys_.contains(cap.issuer))
      return Res::failure(PortErrc::revoked_key, "capability issuer revoked");
    const auto role_st = registry_.verify_role(cap.issuer, KeyRole::capability_issuer);
    if (!role_st.ok()) {
      const auto code = role_st.error().code == PortErrc::not_found ? PortErrc::unauthenticated : role_st.error().code;
      return Res::failure(code, role_st.error().message);
    }
    const auto it = keys_by_id_.find(cap.issuer);
    if (it == keys_by_id_.end()) return Res::failure(PortErrc::unauthenticated, "issuer key missing");
    issuer_desc = it->second;
    min_ep = effective_min_epoch_locked(expected_scope);
  }
  if (const auto pk_st = registry_.verify_public_key_role(issuer_desc.public_key, KeyRole::capability_issuer);
      !pk_st.ok())
    return Res::failure(pk_st.error());
  if (cap.grant.key_epoch != issuer_desc.key_epoch)
    return Res::failure(PortErrc::stale_epoch, "capability key_epoch mismatch");
  if (!wave6_scope_identity_equal(cap.grant.scope, issuer_desc.scope) ||
      !wave6_scope_identity_equal(cap.grant.scope, expected_scope) ||
      !ct_eq(cap.grant.cluster, expected_scope.cluster_uuid))
    return Res::failure(PortErrc::permission_denied, "cross-cell or cross-scope capability rejected");
  if (cap.grant.scope.authority_epoch < issuer_desc.scope.authority_epoch ||
      cap.grant.scope.authority_epoch < expected_scope.authority_epoch ||
      cap.grant.scope.authority_epoch < min_ep)
    return Res::failure(PortErrc::stale_epoch, "capability authority_epoch fenced");

  const auto digest = token::capability_v2_signing_digest(byte_span.first(token::kSignedSize));
  if (!platform::crypto::ed25519_verify(issuer_desc.public_key, std::span<const Byte>(digest), sig))
    return Res::failure(PortErrc::unauthenticated, "invalid capability Ed25519 signature");
  if (!token::valid_grant(cap.grant, policy_) || !map_token_operation(cap.grant.operation).has_value())
    return Res::failure(PortErrc::permission_denied, "capability grant violates policy");
  const std::uint64_t skew = std::min(policy_.max_clock_skew_seconds, token::Policy::kDefaultClockSkewSeconds);
  if (!token::within_clock_window(cap.grant, now_s, skew))
    return Res::failure(PortErrc::stale_epoch, "capability outside clock window");
  return Res::success(std::move(*decoded));
}

Result<VerifiedCapabilityView> Wave6SecurityEngine::verify_capability(
    std::span<const Byte> token_bytes, std::uint64_t now_s, const AuthorityScope& expected_scope) {
  auto dec = verify_capability_decoded(token_bytes, now_s, expected_scope);
  if (!dec) return Result<VerifiedCapabilityView>::failure(dec.error());
  const auto op = map_token_operation(dec.value().grant.operation);
  if (!op) return Result<VerifiedCapabilityView>::failure(PortErrc::permission_denied, "invalid operation");
  const auto& g = dec.value().grant;
  return Result<VerifiedCapabilityView>::success(
      {{g.token_id, dec.value().issuer, g.key_epoch, g.scope, *op, g.target_ino, g.object,
        g.not_before_unix_seconds, g.expires_at_unix_seconds},
       true});
}

Status Wave6SecurityEngine::check_and_mark_replay(
    std::span<const Byte, 16> token_id, std::uint64_t expires_at_s, std::uint64_t now_s) {
  return replay_ledger_.check_and_mark(token_id, expires_at_s, now_s);
}

Status Wave6SecurityEngine::authorize_fenced_action(
    const VerifiedCapabilityView& capability, CapabilityOperation required_op, std::uint64_t current_epoch) const {
  if (!capability.verified) return Status::failure(PortErrc::unauthenticated, "unverified capability");
  if (capability.grant.operation != required_op)
    return Status::failure(PortErrc::permission_denied, "capability operation mismatch");
  if (!is_valid_wave6_scope(capability.grant.scope))
    return Status::failure(PortErrc::permission_denied, "capability lacks Wave-6 cell/scope binding");
  std::uint64_t min_ep = current_epoch;
  {
    std::shared_lock lock(mu_);
    if (revoked_keys_.contains(capability.grant.issuer_id))
      return Status::failure(PortErrc::revoked_key, "capability issuer revoked");
    min_ep = std::max(min_ep, effective_min_epoch_locked(capability.grant.scope));
  }
  const auto role_st = registry_.verify_role(capability.grant.issuer_id, KeyRole::capability_issuer);
  if (!role_st.ok()) {
    const auto code = role_st.error().code == PortErrc::not_found ? PortErrc::unauthenticated : role_st.error().code;
    return Status::failure(code, role_st.error().message);
  }
  return capability.grant.scope.authority_epoch < min_ep
             ? Status::failure(PortErrc::stale_epoch, "capability authority_epoch fenced")
             : Status::success();
}

Status Wave6SecurityEngine::authorize_scoped_session_action(
    std::span<const Byte> token_bytes, const session::StateMachine& session_sm,
    const session::SessionToken& session_token, session::Term term, std::uint64_t server_now_s,
    const AuthorityScope& expected_scope, CapabilityOperation required_op) {
  auto dec = verify_capability_decoded(token_bytes, server_now_s, expected_scope);
  if (!dec) return Status::failure(dec.error());
  const auto& cap = dec.value();
  if (const auto sess_st = session_fences_.verify_session(
          expected_scope, cap.grant.principal, session_sm, session_token, term, server_now_s);
      !sess_st.ok())
    return sess_st;
  if (cap.grant.term != term) return Status::failure(PortErrc::stale_term, "capability term mismatch");
  if (!ct_eq(cap.grant.session.client.bytes, session_token.client.bytes) ||
      cap.grant.session.fencing_epoch != session_token.fencing_epoch)
    return Status::failure(PortErrc::permission_denied, "capability session token mismatch");
  const auto op = map_token_operation(cap.grant.operation);
  if (!op) return Status::failure(PortErrc::permission_denied, "invalid operation");
  const VerifiedCapabilityView view{
      {cap.grant.token_id, cap.issuer, cap.grant.key_epoch, cap.grant.scope, *op, cap.grant.target_ino,
       cap.grant.object, cap.grant.not_before_unix_seconds, cap.grant.expires_at_unix_seconds},
      true};
  if (const auto st = authorize_fenced_action(view, required_op, expected_scope.authority_epoch); !st.ok()) return st;
  return check_and_mark_replay(view.grant.token_id, view.grant.expires_at_s, server_now_s);
}

ReplayLedgerStats Wave6SecurityEngine::replay_stats() const noexcept { return replay_ledger_.stats(); }

Result<format::DurableReceiptV2> Wave6SecurityEngine::sign_receipt_v2(
    const format::DurableReceiptV2& unsigned_receipt) {
  std::shared_lock lock(mu_);
  if (!has_local_v2_receipt_signer_)
    return Result<format::DurableReceiptV2>::failure(PortErrc::unauthenticated, "local v2 receipt signer absent");
  if (revoked_keys_.contains(local_v2_receipt_desc_.key_id))
    return Result<format::DurableReceiptV2>::failure(PortErrc::revoked_key, "local v2 receipt signer revoked");
  if (const auto st = registry_.verify_role(local_v2_receipt_desc_.key_id, KeyRole::node_receipt); !st.ok())
    return Result<format::DurableReceiptV2>::failure(st.error());
  if (!ct_eq(unsigned_receipt.cluster_uuid, local_v2_receipt_desc_.scope.cluster_uuid))
    return Result<format::DurableReceiptV2>::failure(PortErrc::permission_denied, "v2 receipt cluster mismatch");
  if (unsigned_receipt.signer_key_epoch != local_v2_receipt_desc_.key_epoch)
    return Result<format::DurableReceiptV2>::failure(PortErrc::stale_epoch, "v2 receipt key_epoch mismatch");
  const auto signed_r = format::sign_receipt_v2(unsigned_receipt, local_v2_receipt_seed_.view());
  return signed_r ? Result<format::DurableReceiptV2>::success(signed_r.value())
                  : Result<format::DurableReceiptV2>::failure(PortErrc::invalid_argument, "sign_receipt_v2 failed");
}

Status Wave6SecurityEngine::verify_receipt_v2(const format::DurableReceiptV2& receipt) const {
  if (is_zero(receipt.ed25519_sig)) return Status::failure(PortErrc::unauthenticated, "empty receipt sig");
  std::vector<Ed25519PublicKey> candidates;
  bool saw_revoked = false;
  {
    std::shared_lock lock(mu_);
    for (const auto& [kid, desc] : keys_by_id_) {
      if (desc.role != KeyRole::node_receipt || !ct_eq(desc.scope.cluster_uuid, receipt.cluster_uuid) ||
          desc.key_epoch != receipt.signer_key_epoch)
        continue;
      if (revoked_keys_.contains(kid) || !registry_.verify_role(kid, KeyRole::node_receipt).ok()) {
        saw_revoked = true;
        continue;
      }
      candidates.push_back(desc.public_key);
    }
  }
  for (const auto& pk : candidates)
    if (format::verify_receipt_v2_signature(receipt, pk)) return Status::success();
  return saw_revoked ? Status::failure(PortErrc::revoked_key, "v2 receipt signer revoked")
                     : Status::failure(PortErrc::unauthenticated, "v2 receipt verification failed");
}

Result<platform::cluster::EncodedHandle> Wave6SecurityEngine::mint_scoped_file_handle_v22(
    const AuthorityScope& scope, InodeId exposed_ino, std::uint64_t cross_incarnation_monotonic_gen) const {
  using Res = Result<platform::cluster::EncodedHandle>;
  if (!is_valid_wave6_scope(scope) || exposed_ino == 0ULL || cross_incarnation_monotonic_gen == 0ULL)
    return Res::failure(PortErrc::invalid_argument, "invalid scope, exposed_ino, or exposed_generation");
  if (cross_incarnation_monotonic_gen == std::numeric_limits<std::uint64_t>::max())
    return Res::failure(PortErrc::no_space, "exposed_generation UINT64_MAX ceiling rejected");
  if (!ct_eq(scope.cluster_uuid, handle_keyring_.cluster_id()))
    return Res::failure(PortErrc::permission_denied, "handle scope cluster_uuid mismatch");

  {
    std::unique_lock lock(mu_);
    if (scope.authority_epoch < effective_min_epoch_locked(scope))
      return Res::failure(PortErrc::stale_epoch, "cannot mint handle in fenced authority_epoch");
    auto& gen_state = inode_gen_by_ino_[exposed_ino];
    if (cross_incarnation_monotonic_gen <= gen_state.max_minted_gen &&
        gen_state.max_minted_gen != 0ULL)
      return Res::failure(PortErrc::conflict,
                          "exposed_generation must strictly increase across slot incarnations");
    gen_state.max_minted_gen = cross_incarnation_monotonic_gen;
    gen_state.active_min_gen = cross_incarnation_monotonic_gen;
  }

  const Digest256 binding = compute_scoped_handle_binding(scope);
  auto minted = handle_keyring_.mint(
      exposed_ino, cross_incarnation_monotonic_gen,
      platform::cluster::HandleDomain::scoped_file_handle_v22, binding);
  if (!minted) return Res::failure(map_cluster_errc(minted.error().code), "HandleKeyRing mint failed");
  return Res::success(minted.value());
}

Result<platform::cluster::FileHandleClaims> Wave6SecurityEngine::verify_scoped_file_handle_v22(
    const AuthorityScope& expected_scope, const platform::cluster::EncodedHandle& handle) const {
  using Res = Result<platform::cluster::FileHandleClaims>;
  if (!is_valid_wave6_scope(expected_scope))
    return Res::failure(PortErrc::invalid_argument, "invalid expected_scope for handle verification");
  if (!ct_eq(expected_scope.cluster_uuid, handle_keyring_.cluster_id()))
    return Res::failure(PortErrc::permission_denied, "expected_scope cluster_uuid mismatches keyring");

  const Digest256 binding = compute_scoped_handle_binding(expected_scope);
  auto verified = handle_keyring_.verify(
      handle, platform::cluster::HandleDomain::scoped_file_handle_v22, binding);
  if (!verified) return Res::failure(map_cluster_errc(verified.error().code), "handle HMAC or epoch failed");

  const auto& claims = verified.value();
  if (claims.exposed_generation == std::numeric_limits<std::uint64_t>::max())
    return Res::failure(PortErrc::no_space, "invalid UINT64_MAX exposed_generation");

  std::shared_lock lock(mu_);
  if (expected_scope.authority_epoch < effective_min_epoch_locked(expected_scope))
    return Res::failure(PortErrc::stale_epoch, "handle authority_epoch fenced");
  if (const auto it = inode_gen_by_ino_.find(claims.exposed_ino);
      it != inode_gen_by_ino_.end() && claims.exposed_generation < it->second.active_min_gen)
    return Res::failure(PortErrc::stale_epoch, "stale ABA handle from recycled slot incarnation");
  return Res::success(claims);
}

Result<format::w6::ProductWriteReceiptV22> Wave6SecurityEngine::sign_product_write_receipt_v22(
    const format::w6::ProductWriteReceiptV22& unsigned_receipt) {
  using Res = Result<format::w6::ProductWriteReceiptV22>;
  std::shared_lock lock(mu_);
  if (!has_local_product_receipt_signer_)
    return Res::failure(PortErrc::unauthenticated, "local ProductWriteReceiptV22 signer not configured");
  const auto& bind = local_product_receipt_binding_;
  if (revoked_keys_.contains(bind.descriptor.key_id))
    return Res::failure(PortErrc::revoked_key, "local node_receipt key revoked");
  if (const auto st = registry_.verify_role(bind.descriptor.key_id, KeyRole::node_receipt); !st.ok())
    return Res::failure(st.error());
  if (!ct_eq(unsigned_receipt.cluster_uuid, bind.descriptor.scope.cluster_uuid) ||
      !ct_eq(unsigned_receipt.cell_uuid, bind.descriptor.scope.cell_uuid) ||
      !ct_eq(unsigned_receipt.authority_scope_id, bind.descriptor.scope.authority_scope_id) ||
      !ct_eq(unsigned_receipt.device_incarnation, bind.device_incarnation) ||
      unsigned_receipt.signer_node_id != bind.signer_node_id)
    return Res::failure(PortErrc::permission_denied, "HFWR v2.2 receipt scope/node/incarnation mismatch");
  if (unsigned_receipt.signer_key_epoch != bind.descriptor.key_epoch)
    return Res::failure(PortErrc::stale_epoch, "HFWR v2.2 signer_key_epoch mismatch");

  auto signed_res = format::w6::sign_hfwr_v22(unsigned_receipt, local_product_receipt_seed_.view());
  return signed_res ? Res::success(signed_res.value())
                    : Res::failure(PortErrc::invalid_argument, "sign_hfwr_v22 failed body validation");
}

Status Wave6SecurityEngine::verify_product_write_receipt_v22(
    const format::w6::ProductWriteReceiptV22& receipt,
    const format::w6::ProductStripeLayoutV22& expected_layout) const {
  if (format::w6::validate_hfpx_v22(expected_layout).code != format::FormatErrc::none)
    return Status::failure(PortErrc::invalid_argument, "invalid expected HFPX v2.2 layout");
  if (format::w6::validate_hfwr_v22_body(receipt).code != format::FormatErrc::none ||
      is_zero(receipt.ed25519_signature))
    return Status::failure(PortErrc::invalid_argument, "invalid HFWR v2.2 receipt body");

  const auto expected_ldigest = format::w6::compute_hfpx_layout_digest(expected_layout);
  if (!expected_ldigest) return Status::failure(PortErrc::invalid_argument, "HFPX layout digest failed");

  if (!ct_eq(receipt.cluster_uuid, expected_layout.cluster_uuid) ||
      !ct_eq(receipt.cell_uuid, expected_layout.cell_uuid) ||
      !ct_eq(receipt.authority_scope_id, expected_layout.authority_scope_id))
    return Status::failure(PortErrc::permission_denied, "HFWR v2.2 cross-cell/cluster/scope transplant rejected");
  if (!ct_eq(receipt.layout_digest, expected_ldigest.value()))
    return Status::failure(PortErrc::permission_denied,
                           "HFWR v2.2 layout_digest transplant rejected (allocation_gen/epoch/extent mismatch)");
  if (receipt.placement_epoch != expected_layout.placement_epoch)
    return Status::failure(PortErrc::stale_epoch, "HFWR v2.2 placement_epoch mismatch");

  const AuthorityScope layout_scope{
      expected_layout.cluster_uuid, expected_layout.cell_uuid,
      expected_layout.authority_scope_id, expected_layout.authority_epoch};

  NodeReceiptSignerBindingV22 bound_signer{};
  bool has_bound_signer = false;
  std::optional<format::w6::ProductRaidGeometryV22> geom_opt;
  {
    std::shared_lock lock(mu_);
    if (expected_layout.authority_epoch < effective_min_epoch_locked(layout_scope))
      return Status::failure(PortErrc::stale_epoch, "HFPX/HFWR v2.2 authority_epoch fenced");
    if (const auto git = geometries_by_id_.find(expected_layout.geometry_id); git != geometries_by_id_.end())
      geom_opt = git->second;
    if (const auto nit = node_receipt_by_node_id_.find(receipt.signer_node_id); nit != node_receipt_by_node_id_.end()) {
      bound_signer = nit->second;
      has_bound_signer = true;
    }
  }

  if (geom_opt.has_value()) {
    if (format::w6::validate_hfwr_against_layout(receipt, *geom_opt, expected_layout).code !=
        format::FormatErrc::none)
      return Status::failure(PortErrc::permission_denied, "HFWR v2.2 axis_coordinates/flat_index/shard_bytes mismatch");
  }

  if (has_bound_signer) {
    const auto& desc = bound_signer.descriptor;
    {
      std::shared_lock lock(mu_);
      if (revoked_keys_.contains(desc.key_id))
        return Status::failure(PortErrc::revoked_key, "HFWR v2.2 node_receipt signer revoked");
    }
    if (const auto role_st = registry_.verify_role(desc.key_id, KeyRole::node_receipt); !role_st.ok())
      return role_st;
    if (const auto pk_st = registry_.verify_public_key_role(desc.public_key, KeyRole::node_receipt); !pk_st.ok())
      return pk_st;
    if (!ct_eq(desc.scope.cluster_uuid, receipt.cluster_uuid) ||
        !ct_eq(desc.scope.cell_uuid, receipt.cell_uuid) ||
        !ct_eq(desc.scope.authority_scope_id, receipt.authority_scope_id))
      return Status::failure(PortErrc::permission_denied, "HFWR v2.2 signer bound to different cell/scope");
    if (!ct_eq(bound_signer.device_incarnation, receipt.device_incarnation))
      return Status::failure(PortErrc::permission_denied, "HFWR v2.2 stale device_incarnation rejected");
    if (desc.key_epoch != receipt.signer_key_epoch)
      return Status::failure(PortErrc::stale_epoch, "HFWR v2.2 signer_key_epoch mismatch");
    if (!format::w6::verify_hfwr_v22_signature(receipt, desc.public_key))
      return Status::failure(PortErrc::unauthenticated, "HFWR v2.2 Ed25519 signature invalid");
    return Status::success();
  }

  // Fallback check if key was registered only via register_key_role: detect
  // cross-role signing attempts deterministically!
  std::shared_lock lock(mu_);
  bool saw_revoked = false;
  for (const auto& [kid, desc] : keys_by_id_) {
    if (!format::w6::verify_hfwr_v22_signature(receipt, desc.public_key)) continue;
    if (desc.role != KeyRole::node_receipt)
      return Status::failure(PortErrc::key_role_violation, "HFWR v2.2 signed by non-node_receipt key role");
    if (revoked_keys_.contains(kid) || !registry_.verify_role(kid, KeyRole::node_receipt).ok()) {
      saw_revoked = true;
      continue;
    }
    if (!ct_eq(desc.scope.cluster_uuid, receipt.cluster_uuid) ||
        !ct_eq(desc.scope.cell_uuid, receipt.cell_uuid) ||
        !ct_eq(desc.scope.authority_scope_id, receipt.authority_scope_id))
      return Status::failure(PortErrc::permission_denied, "HFWR v2.2 cross-cell/scope signer key");
    if (desc.key_epoch != receipt.signer_key_epoch)
      return Status::failure(PortErrc::stale_epoch, "HFWR v2.2 signer_key_epoch mismatch");
    return Status::success();
  }
  return saw_revoked ? Status::failure(PortErrc::revoked_key, "HFWR v2.2 signer revoked")
                     : Status::failure(PortErrc::unauthenticated, "HFWR v2.2 signer unknown or invalid signature");
}

Status Wave6SecurityEngine::verify_product_write_receipt_slot_v22(
    const format::w6::ProductWriteReceiptV22& receipt,
    const format::w6::ProductStripeLayoutV22& expected_layout,
    std::uint32_t expected_flat_index, const Digest256& expected_shard_leaf_digest) const {
  if (is_zero(expected_shard_leaf_digest))
    return Status::failure(PortErrc::invalid_argument, "zero expected_shard_leaf_digest");
  if (receipt.flat_index != expected_flat_index)
    return Status::failure(PortErrc::permission_denied, "HFWR v2.2 shard_slot (flat_index) transplant rejected");
  if (!ct_eq(receipt.shard_leaf_digest, expected_shard_leaf_digest))
    return Status::failure(PortErrc::checksum_mismatch, "HFWR v2.2 shard_leaf_digest mismatch");
  return verify_product_write_receipt_v22(receipt, expected_layout);
}

Status Wave6SecurityEngine::verify_complete_stripe_receipts_v22(
    std::span<const format::w6::ProductWriteReceiptV22> full_receipts,
    const format::w6::ProductStripeLayoutV22& expected_layout,
    const format::w6::ProductRaidGeometryV22& expected_geometry) const {
  if (format::w6::validate_hfpr_v22(expected_geometry).code != format::FormatErrc::none ||
      format::w6::validate_hfpx_against_geometry(expected_layout, expected_geometry).code !=
          format::FormatErrc::none)
    return Status::failure(PortErrc::invalid_argument, "HFPX layout incompatible with HFPR geometry");
  if (full_receipts.size() != expected_geometry.total_positions)
    return Status::failure(PortErrc::insufficient_shards,
                           "degraded publication forbidden: incomplete N_c HFWR v2.2 receipt set");

  std::vector<bool> seen_slots(expected_geometry.total_positions, false);
  std::set<std::uint64_t> seen_nodes;
  for (const auto& r : full_receipts) {
    if (format::w6::validate_hfwr_against_layout(r, expected_geometry, expected_layout).code !=
        format::FormatErrc::none)
      return Status::failure(PortErrc::permission_denied, "HFWR v2.2 failed HFPR/HFPX slot validation");
    if (r.flat_index >= expected_geometry.total_positions || seen_slots[r.flat_index])
      return Status::failure(PortErrc::conflict, "duplicate or out-of-range HFWR v2.2 flat_index");
    if (!seen_nodes.insert(r.signer_node_id).second)
      return Status::failure(PortErrc::conflict, "colocated duplicate signer_node_id in stripe receipts");
    if (const auto st = verify_product_write_receipt_v22(r, expected_layout); !st.ok()) return st;
    seen_slots[r.flat_index] = true;
  }
  return Status::success();
}

Status Wave6SecurityEngine::verify_quorum_cert_v21(const QuorumCertVerifyInput& input) const {
  const auto& cert = input.cert;
  if (format::validate_quorum_cert_v21_structure(cert, input.committed_features, 0).code !=
      format::FormatErrc::none)
    return Status::failure(PortErrc::unauthenticated, "QuorumCertV21 failed wire structure check");
  if (!ct_eq(cert.target_digest, input.expected_payload_digest))
    return Status::failure(PortErrc::unauthenticated, "QuorumCertV21 target_digest mismatch");

  if (cert.purpose_tag != format::QuorumPurposeTag::gc_erase_v20) {
    if (cert.authority_epoch == 0ULL || is_zero(cert.authority_scope_id))
      return Status::failure(PortErrc::invalid_argument, "Wave-6 QuorumCertV21 missing scope or epoch");
    if ((cert.purpose_tag == format::QuorumPurposeTag::cell_placement ||
         cert.purpose_tag == format::QuorumPurposeTag::hfpt_cutover ||
         cert.purpose_tag == format::QuorumPurposeTag::gc_erase_v21_physical_layout) &&
        is_zero(cert.cell_uuid))
      return Status::failure(PortErrc::invalid_argument, "cell-bound QuorumCertV21 missing cell_uuid");
  }

  const bool is_joint = (cert.cert_kind == format::QuorumCertKind::cft_joint_old_new);
  if (is_zero(input.old_config.config_digest) || input.old_config.voters.empty() ||
      !ct_eq(cert.old_config_digest, input.old_config.config_digest))
    return Status::failure(PortErrc::unauthenticated, "QuorumCertV21 old_config_digest mismatch");
  if (is_joint && (!input.new_config.has_value() || is_zero(input.new_config->config_digest) ||
                   input.new_config->voters.empty() ||
                   !ct_eq(cert.new_config_digest, input.new_config->config_digest)))
    return Status::failure(PortErrc::unauthenticated, "QuorumCertV21 joint new_config_digest mismatch");

  const AuthorityScope cert_scope{cert.cluster_uuid, cert.cell_uuid, cert.authority_scope_id, cert.authority_epoch};

  auto check_voter_set = [&](const std::vector<format::QuorumVoterKey>& voters) -> Status {
    for (std::size_t i = 0; i != voters.size(); ++i) {
      const auto& v = voters[i];
      if (v.node_id == 0ULL || v.key_epoch == 0ULL || is_zero(v.public_key))
        return Status::failure(PortErrc::invalid_argument, "invalid voter entry in config");
      for (std::size_t j = 0; j != i; ++j) {
        if (voters[j].node_id == v.node_id || ct_eq(voters[j].public_key, v.public_key))
          return Status::failure(PortErrc::conflict, "duplicate voter node_id or public_key in config");
      }
      if (v.revoked) return Status::failure(PortErrc::revoked_key, "voter marked revoked in config");

      const auto pk_st = registry_.verify_public_key_role(v.public_key, KeyRole::consensus_voter);
      if (!pk_st.ok()) {
        const auto code = pk_st.error().code == PortErrc::not_found ? PortErrc::unauthenticated : pk_st.error().code;
        return Status::failure(code, pk_st.error().message);
      }
      const auto kid_it = key_id_by_pubkey_.find(v.public_key);
      if (kid_it == key_id_by_pubkey_.end())
        return Status::failure(PortErrc::unauthenticated, "voter key_id missing");
      if (revoked_keys_.contains(kid_it->second))
        return Status::failure(PortErrc::revoked_key, "consensus_voter key revoked");
      const auto& desc = keys_by_id_.at(kid_it->second);
      if (desc.key_epoch != v.key_epoch)
        return Status::failure(PortErrc::stale_epoch, "consensus_voter key_epoch mismatch");
      if (!ct_eq(desc.scope.cluster_uuid, cert.cluster_uuid) ||
          (!is_zero(cert.cell_uuid) && !is_zero(desc.scope.cell_uuid) &&
           !ct_eq(desc.scope.cell_uuid, cert.cell_uuid)) ||
          (!is_zero(cert.authority_scope_id) && !is_zero(desc.scope.authority_scope_id) &&
           !ct_eq(desc.scope.authority_scope_id, cert.authority_scope_id)))
        return Status::failure(PortErrc::permission_denied, "consensus_voter scope mismatch");
    }
    return Status::success();
  };

  {
    std::shared_lock lock(mu_);
    if (cert.purpose_tag != format::QuorumPurposeTag::gc_erase_v20 &&
        cert.authority_epoch < effective_min_epoch_locked(cert_scope))
      return Status::failure(PortErrc::stale_epoch, "QuorumCertV21 authority_epoch fenced");
    if (const auto st = check_voter_set(input.old_config.voters); !st.ok()) return st;
    if (is_joint) {
      if (const auto st = check_voter_set(input.new_config->voters); !st.ok()) return st;
    }
  }

  // Zero-trust independent recomputation of old & new quorum thresholds and
  // distinct registered consensus-voter keys signing the full domain preimage.
  const std::uint16_t recomputed_old_min =
      static_cast<std::uint16_t>(input.old_config.voters.size() / 2U + 1U);
  const std::uint16_t recomputed_new_min =
      is_joint ? static_cast<std::uint16_t>(input.new_config->voters.size() / 2U + 1U) : 0U;

  auto find_voter = [](const format::ResolvedVoterConfig& cfg,
                       std::uint64_t node_id) -> const format::QuorumVoterKey* {
    for (const auto& v : cfg.voters)
      if (v.node_id == node_id) return &v;
    return nullptr;
  };

  const Digest256 signing_digest = format::quorum_cert_signing_digest(cert);
  std::set<Ed25519PublicKey> distinct_old_keys;
  std::set<Ed25519PublicKey> distinct_new_keys;
  std::uint64_t prev_node_id = 0ULL;

  for (std::size_t i = 0; i != cert.signers.size(); ++i) {
    const auto& entry = cert.signers[i];
    if (i != 0U && entry.node_id <= prev_node_id)
      return Status::failure(PortErrc::unauthenticated, "non-ascending or duplicate signer node_id");
    prev_node_id = entry.node_id;

    const auto* old_v = find_voter(input.old_config, entry.node_id);
    const auto* new_v = is_joint ? find_voter(*input.new_config, entry.node_id) : nullptr;
    std::uint8_t recomputed_role_mask = 0U;
    const format::QuorumVoterKey* holder = nullptr;

    if (old_v != nullptr) {
      if (old_v->key_epoch != entry.key_epoch)
        return Status::failure(PortErrc::stale_epoch, "signer old_config key_epoch mismatch");
      recomputed_role_mask |= format::kQuorumRoleOld;
      holder = old_v;
    }
    if (new_v != nullptr) {
      if (new_v->key_epoch != entry.key_epoch)
        return Status::failure(PortErrc::stale_epoch, "signer new_config key_epoch mismatch");
      if (holder != nullptr && !ct_eq(holder->public_key, new_v->public_key))
        return Status::failure(PortErrc::conflict, "joint voter conflicting public_key across configs");
      recomputed_role_mask |= format::kQuorumRoleNew;
      holder = new_v;
    }
    if (recomputed_role_mask == 0U || entry.config_role_mask != recomputed_role_mask || holder == nullptr)
      return Status::failure(PortErrc::unauthenticated, "forged or non-member QuorumCertV21 config_role_mask");
    if (!platform::crypto::ed25519_verify(holder->public_key, std::span<const Byte>(signing_digest),
                                          entry.ed25519_sig))
      return Status::failure(PortErrc::unauthenticated, "QuorumCertV21 Ed25519 signature invalid");

    if ((recomputed_role_mask & format::kQuorumRoleOld) != 0U) distinct_old_keys.insert(holder->public_key);
    if ((recomputed_role_mask & format::kQuorumRoleNew) != 0U) distinct_new_keys.insert(holder->public_key);
  }

  if (distinct_old_keys.size() < recomputed_old_min || (is_joint && distinct_new_keys.size() < recomputed_new_min))
    return Status::failure(PortErrc::quorum_unavailable, "insufficient distinct consensus_voter signatures");

  if (format::verify_quorum_cert_v21(cert, input.expected_payload_digest, input.old_config, input.new_config,
                                     input.committed_features)
          .code != format::FormatErrc::none)
    return Status::failure(PortErrc::unauthenticated, "QuorumCertV21 header threshold/config mismatch");
  return Status::success();
}

Status Wave6SecurityEngine::verify_scoped_quorum_cert_v21(
    const QuorumCertVerifyInput& input, const AuthorityScope& expected_scope,
    format::QuorumPurposeTag expected_purpose, std::uint64_t min_raft_term) const {
  if (is_zero(expected_scope.cluster_uuid) || expected_scope.authority_epoch == 0ULL)
    return Status::failure(PortErrc::invalid_argument, "invalid expected_scope for QuorumCertV21");
  const auto& cert = input.cert;
  if (cert.purpose_tag != expected_purpose)
    return Status::failure(PortErrc::permission_denied, "QuorumCertV21 purpose_tag replay rejected");
  if (!ct_eq(cert.cluster_uuid, expected_scope.cluster_uuid) ||
      !ct_eq(cert.cell_uuid, expected_scope.cell_uuid) ||
      !ct_eq(cert.authority_scope_id, expected_scope.authority_scope_id))
    return Status::failure(PortErrc::permission_denied, "QuorumCertV21 cross-cell/scope replay rejected");
  if (cert.authority_epoch < expected_scope.authority_epoch)
    return Status::failure(PortErrc::stale_epoch, "QuorumCertV21 authority_epoch stale");
  if (cert.raft_term < min_raft_term)
    return Status::failure(PortErrc::stale_term, "QuorumCertV21 raft_term stale");
  return verify_quorum_cert_v21(input);
}

Status Wave6SecurityEngine::verify_collab_event_v21(const format::w6::CollabEventV21& event) const {
  if (!format::w6::encode_hfev_signed_envelope_v21(event).has_value())
    return Status::failure(PortErrc::invalid_argument, "malformed HFEV v2.1 signed envelope");

  ScopedKeyDescriptor actor_desc{};
  {
    std::shared_lock lock(mu_);
    if (revoked_keys_.contains(event.body.actor_key_id))
      return Status::failure(PortErrc::revoked_key, "HFEV developer/CI actor key revoked");
    const auto role_st = registry_.verify_role(event.body.actor_key_id, KeyRole::developer_ci);
    if (!role_st.ok()) {
      const auto code = role_st.error().code == PortErrc::not_found ? PortErrc::unauthenticated : role_st.error().code;
      return Status::failure(code, role_st.error().message);
    }
    const auto it = keys_by_id_.find(event.body.actor_key_id);
    if (it == keys_by_id_.end())
      return Status::failure(PortErrc::unauthenticated, "HFEV actor descriptor not found");
    actor_desc = it->second;
    const AuthorityScope ev_scope{event.body.origin_cluster_uuid, actor_desc.scope.cell_uuid,
                                  event.body.authority_scope, event.body.authority_epoch};
    if (event.body.authority_epoch < effective_min_epoch_locked(ev_scope))
      return Status::failure(PortErrc::stale_epoch, "HFEV authority_epoch fenced");
  }

  if (const auto pk_st = registry_.verify_public_key_role(actor_desc.public_key, KeyRole::developer_ci); !pk_st.ok())
    return pk_st;
  if (actor_desc.key_epoch != event.body.actor_key_epoch)
    return Status::failure(PortErrc::stale_epoch, "HFEV actor_key_epoch mismatch");
  if (!ct_eq(actor_desc.scope.cluster_uuid, event.body.origin_cluster_uuid) ||
      !ct_eq(actor_desc.scope.authority_scope_id, event.body.authority_scope) ||
      event.body.authority_epoch < actor_desc.scope.authority_epoch)
    return Status::failure(PortErrc::permission_denied, "HFEV actor scope/cluster/epoch mismatch");

  if (event.sig_alg == format::w6::HfevSigAlg::ed25519) {
    return format::w6::verify_hfev_ed25519_v21(event, actor_desc.public_key)
               ? Status::success()
               : Status::failure(PortErrc::unauthenticated, "HFEV Ed25519 signature invalid");
  }
  if (event.sig_alg == format::w6::HfevSigAlg::ssh_ed25519_sshsig) {
    const auto dig = format::w6::compute_hfev_signing_digest_v22(
        event.body, format::w6::HfevSigAlg::ssh_ed25519_sshsig);
    if (!dig || !verify_sshsig_ed25519_envelope(event.signature, dig.value(), actor_desc.public_key))
      return Status::failure(PortErrc::unauthenticated, "HFEV SSHSIG signature or namespace invalid");
    return Status::success();
  }
  return Status::failure(PortErrc::invalid_argument, "unsupported HFEV signature algorithm");
}

Status Wave6SecurityEngine::verify_scoped_collab_event_v21(
    const format::w6::CollabEventV21& event, const AuthorityScope& expected_scope) const {
  if (!is_valid_wave6_scope(expected_scope))
    return Status::failure(PortErrc::invalid_argument, "invalid expected_scope");
  if (!ct_eq(event.body.origin_cluster_uuid, expected_scope.cluster_uuid) ||
      !ct_eq(event.body.authority_scope, expected_scope.authority_scope_id))
    return Status::failure(PortErrc::permission_denied, "HFEV cross-cluster or cross-scope replay");
  if (event.body.authority_epoch < expected_scope.authority_epoch)
    return Status::failure(PortErrc::stale_epoch, "HFEV authority_epoch stale");
  {
    std::shared_lock lock(mu_);
    const auto it = keys_by_id_.find(event.body.actor_key_id);
    if (it != keys_by_id_.end() && !ct_eq(it->second.scope.cell_uuid, expected_scope.cell_uuid))
      return Status::failure(PortErrc::permission_denied, "HFEV cross-cell actor replay");
  }
  return verify_collab_event_v21(event);
}

Result<CiRunnerLeaseTokenV22> Wave6SecurityEngine::issue_ci_runner_lease_v22(
    const CiRunnerLeaseGrantV22& grant) const {
  using Res = Result<CiRunnerLeaseTokenV22>;
  ScopedKeyDescriptor issuer_desc{};
  Signature512 sig{};
  {
    std::shared_lock lock(mu_);
    if (!has_local_ci_lease_issuer_)
      return Res::failure(PortErrc::unauthenticated, "local CI lease issuer not configured");
    issuer_desc = local_ci_lease_issuer_desc_;
    if (revoked_keys_.contains(issuer_desc.key_id))
      return Res::failure(PortErrc::revoked_key, "CI lease issuer key revoked");
    if (const auto st = registry_.verify_role(issuer_desc.key_id, KeyRole::capability_issuer); !st.ok())
      return Res::failure(st.error());
    if (!wave6_scope_identity_equal(grant.scope, issuer_desc.scope) ||
        grant.scope.authority_epoch < issuer_desc.scope.authority_epoch ||
        grant.scope.authority_epoch < effective_min_epoch_locked(grant.scope))
      return Res::failure(PortErrc::permission_denied, "CI lease grant scope mismatch or fenced");
    if (revoked_keys_.contains(grant.runner_actor_key_id))
      return Res::failure(PortErrc::revoked_key, "target CI runner developer_ci key is revoked");
    if (const auto rst = registry_.verify_role(grant.runner_actor_key_id, KeyRole::developer_ci); !rst.ok())
      return Res::failure(rst.error());
    const auto& runner_desc = keys_by_id_.at(grant.runner_actor_key_id);
    if (!wave6_scope_identity_equal(runner_desc.scope, grant.scope))
      return Res::failure(PortErrc::permission_denied, "CI runner key bound to different cell/scope");

    const auto dig = compute_ci_lease_signing_digest(grant, issuer_desc.key_id, issuer_desc.key_epoch);
    if (!dig) return Res::failure(dig.error());
    const auto s = platform::crypto::ed25519_sign(local_ci_lease_issuer_seed_.view(),
                                                  std::span<const Byte>(dig.value()));
    if (!s) return Res::failure(PortErrc::internal_error, "CI lease Ed25519 sign failed");
    sig = s.value();
  }
  return Res::success(CiRunnerLeaseTokenV22{grant, issuer_desc.key_id, issuer_desc.key_epoch, sig});
}

Status Wave6SecurityEngine::verify_ci_runner_lease_v22(
    const CiRunnerLeaseTokenV22& lease_token, const AuthorityScope& expected_scope, std::uint64_t now_s) const {
  if (!is_valid_wave6_scope(expected_scope) || is_zero(lease_token.ed25519_signature))
    return Status::failure(PortErrc::invalid_argument, "invalid expected_scope or empty CI lease signature");
  const auto& g = lease_token.grant;
  if (!wave6_scope_identity_equal(g.scope, expected_scope))
    return Status::failure(PortErrc::permission_denied, "cross-cell/scope CI runner lease rejected");
  if (g.scope.authority_epoch < expected_scope.authority_epoch)
    return Status::failure(PortErrc::stale_epoch, "CI runner lease authority_epoch stale");

  const std::uint64_t skew = std::min(policy_.max_clock_skew_seconds, token::Policy::kDefaultClockSkewSeconds);
  if (now_s + skew < g.issued_at_s || now_s >= g.expires_at_s)
    return Status::failure(PortErrc::stale_epoch, "CI runner lease expired or not yet valid");

  const auto dig = compute_ci_lease_signing_digest(g, lease_token.issuer_key_id, lease_token.issuer_key_epoch);
  if (!dig) return Status::failure(dig.error());

  ScopedKeyDescriptor issuer_desc{};
  {
    std::shared_lock lock(mu_);
    if (consumed_ci_leases_.contains(g.lease_id))
      return Status::failure(PortErrc::replay_detected, "CI runner lease already consumed");
    if (revoked_keys_.contains(lease_token.issuer_key_id) || revoked_keys_.contains(g.runner_actor_key_id))
      return Status::failure(PortErrc::revoked_key, "CI lease issuer or runner key revoked");
    if (g.scope.authority_epoch < effective_min_epoch_locked(expected_scope))
      return Status::failure(PortErrc::stale_epoch, "CI lease scope fenced");
    if (const auto ist = registry_.verify_role(lease_token.issuer_key_id, KeyRole::capability_issuer); !ist.ok())
      return ist.error().code == PortErrc::not_found
                 ? Status::failure(PortErrc::unauthenticated, "CI lease issuer unknown")
                 : ist;
    if (const auto rst = registry_.verify_role(g.runner_actor_key_id, KeyRole::developer_ci); !rst.ok())
      return rst.error().code == PortErrc::not_found
                 ? Status::failure(PortErrc::unauthenticated, "CI runner key unknown")
                 : rst;
    issuer_desc = keys_by_id_.at(lease_token.issuer_key_id);
    const auto& runner_desc = keys_by_id_.at(g.runner_actor_key_id);
    if (!wave6_scope_identity_equal(issuer_desc.scope, expected_scope) ||
        !wave6_scope_identity_equal(runner_desc.scope, expected_scope))
      return Status::failure(PortErrc::permission_denied, "CI issuer or runner scope mismatch");
  }
  if (issuer_desc.key_epoch != lease_token.issuer_key_epoch)
    return Status::failure(PortErrc::stale_epoch, "CI lease issuer_key_epoch mismatch");
  if (!platform::crypto::ed25519_verify(issuer_desc.public_key, std::span<const Byte>(dig.value()),
                                        lease_token.ed25519_signature))
    return Status::failure(PortErrc::unauthenticated, "CI runner lease Ed25519 signature invalid");
  return Status::success();
}

Status Wave6SecurityEngine::verify_and_consume_ci_check_completed_v22(
    const CiRunnerLeaseTokenV22& lease_token, const format::w6::CollabEventV21& check_event,
    std::span<const Byte> canonical_check_payload, const AuthorityScope& expected_scope, std::uint64_t now_s) {
  if (check_event.body.event_kind != format::w6::HfevEventKind::check_completed)
    return Status::failure(PortErrc::invalid_argument, "HFEV event is not CHECK_COMPLETED");
  if (const auto lst = verify_ci_runner_lease_v22(lease_token, expected_scope, now_s); !lst.ok()) return lst;
  if (const auto est = verify_scoped_collab_event_v21(check_event, expected_scope); !est.ok()) return est;

  const auto decoded_payload = format::w6::decode_hfev_check_completed_payload(canonical_check_payload);
  if (!decoded_payload) return Status::failure(PortErrc::invalid_argument, "malformed CHECK_COMPLETED payload");
  const Digest256 expected_pdig = format::w6::compute_hfev_payload_digest_v21(
      format::w6::HfevEventKind::check_completed, canonical_check_payload);
  if (!ct_eq(check_event.body.payload_digest, expected_pdig))
    return Status::failure(PortErrc::checksum_mismatch, "CHECK_COMPLETED payload_digest mismatch");

  const auto& g = lease_token.grant;
  const auto& p = decoded_payload.value();
  if (!ct_eq(check_event.body.actor_key_id, g.runner_actor_key_id) ||
      !ct_eq(check_event.body.repository_id, g.repository_id) ||
      !ct_eq(check_event.body.policy_root, g.policy_root) ||
      check_event.body.authority_epoch != g.scope.authority_epoch ||
      !ct_eq(p.job_id, g.job_id) || p.attempt != g.attempt ||
      !ct_eq(p.candidate_commit, g.candidate_commit) || !ct_eq(p.candidate_tree, g.candidate_tree) ||
      !ct_eq(p.pipeline_digest, g.pipeline_digest) || p.train_gen != g.train_gen || !ct_eq(p.lease_id, g.lease_id))
    return Status::failure(PortErrc::permission_denied, "CHECK_COMPLETED mismatches bound CI runner lease");

  std::unique_lock lock(mu_);
  if (!consumed_ci_leases_.insert(g.lease_id).second)
    return Status::failure(PortErrc::replay_detected, "CI runner lease already consumed");
  return replay_ledger_.check_and_mark(g.lease_id, g.expires_at_s, now_s);
}

Result<Bytes> Wave6SecurityEngine::export_cluster_security_snapshot(
    const Uuid& cluster_uuid, std::uint64_t last_applied_raft_index) const {
  Wave6ClusterSecuritySnapshotV22 snap{};
  snap.cluster_uuid = cluster_uuid;
  snap.last_applied_raft_index = last_applied_raft_index;
  {
    std::shared_lock lock(mu_);
    snap.global_min_epoch = global_min_epoch_;
    snap.registered_keys.reserve(keys_by_id_.size());
    for (const auto& [id, desc] : keys_by_id_) {
      (void)id;
      snap.registered_keys.push_back(desc);
    }
    std::sort(snap.registered_keys.begin(), snap.registered_keys.end(),
              [](const ScopedKeyDescriptor& a, const ScopedKeyDescriptor& b) { return a.key_id < b.key_id; });

    snap.node_receipt_bindings.reserve(node_receipt_by_node_id_.size());
    for (const auto& [nid, b] : node_receipt_by_node_id_) {
      snap.node_receipt_bindings.push_back({nid, b.descriptor.key_id, b.device_incarnation});
    }
    std::sort(snap.node_receipt_bindings.begin(), snap.node_receipt_bindings.end(),
              [](const auto& a, const auto& b) { return a.signer_node_id < b.signer_node_id; });

    snap.revoked_keys.reserve(revoked_keys_.size());
    for (const auto& [id, ep] : revoked_keys_) {
      snap.revoked_keys.push_back({id, ep});
    }
    std::sort(snap.revoked_keys.begin(), snap.revoked_keys.end(),
              [](const auto& a, const auto& b) { return a.key_id < b.key_id; });

    snap.inode_exposure_generations.reserve(inode_gen_by_ino_.size());
    for (const auto& [ino, st] : inode_gen_by_ino_) {
      snap.inode_exposure_generations.push_back({ino, st.max_minted_gen, st.active_min_gen});
    }
    std::sort(snap.inode_exposure_generations.begin(), snap.inode_exposure_generations.end(),
              [](const auto& a, const auto& b) { return a.exposed_ino < b.exposed_ino; });
  }
  snap.scope_epoch_watermarks = session_fences_.exported_scope_watermarks();
  return encode_wave6_cluster_security_snapshot(snap);
}

Status Wave6SecurityEngine::restore_cluster_security_snapshot(std::span<const Byte> encoded) {
  auto decoded = decode_wave6_cluster_security_snapshot(encoded);
  if (!decoded) return Status::failure(decoded.error());
  const auto& snap = decoded.value();

  platform::ports::KeyRoleRegistry next_reg;
  std::unordered_map<Digest256, ScopedKeyDescriptor, DigestHash> next_keys;
  std::unordered_map<Ed25519PublicKey, Digest256, DigestHash> next_pk;
  std::unordered_map<std::uint64_t, NodeReceiptSignerBindingV22> next_node_binds;
  std::unordered_map<Digest256, std::uint64_t, DigestHash> next_rev;
  std::unordered_map<InodeId, InodeGenState> next_igen;

  for (const auto& desc : snap.registered_keys) {
    if (const auto st = next_reg.register_key(desc); !st.ok()) return st;
    next_keys[desc.key_id] = desc;
    next_pk[desc.public_key] = desc.key_id;
  }
  for (const auto& nb : snap.node_receipt_bindings) {
    const auto it = next_keys.find(nb.key_id);
    if (it == next_keys.end() || it->second.role != KeyRole::node_receipt)
      return Status::failure(PortErrc::corrupt_data, "snapshot node_receipt binding references invalid key");
    next_node_binds[nb.signer_node_id] = {it->second, nb.signer_node_id, nb.device_incarnation};
  }
  std::uint64_t max_ep = snap.global_min_epoch;
  for (const auto& rev : snap.revoked_keys) {
    next_rev[rev.key_id] = rev.revoke_epoch;
    max_ep = std::max(max_ep, rev.revoke_epoch);
    (void)next_reg.revoke_key(rev.key_id);
  }
  for (const auto& ig : snap.inode_exposure_generations) {
    next_igen[ig.exposed_ino] = {ig.max_exposed_generation, ig.active_min_generation};
  }
  if (const auto wst = session_fences_.restore_scope_watermarks(snap.scope_epoch_watermarks); !wst.ok())
    return wst;

  std::unique_lock lock(mu_);
  registry_.clear();
  for (const auto& desc : snap.registered_keys) {
    if (const auto st = registry_.register_key(desc); !st.ok()) return st;
  }
  for (const auto& rev : snap.revoked_keys) {
    (void)registry_.revoke_key(rev.key_id);
  }
  keys_by_id_ = std::move(next_keys);
  key_id_by_pubkey_ = std::move(next_pk);
  node_receipt_by_node_id_ = std::move(next_node_binds);
  revoked_keys_ = std::move(next_rev);
  for (const auto& [ino, st] : next_igen) {
    auto& cur = inode_gen_by_ino_[ino];
    cur.max_minted_gen = std::max(cur.max_minted_gen, st.max_minted_gen);
    cur.active_min_gen = std::max(cur.active_min_gen, st.active_min_gen);
  }
  global_min_epoch_ = std::max(global_min_epoch_, max_ep);
  return Status::success();
}

std::unique_ptr<platform::ports::w6::Wave6CapabilityAuthPort>
make_wave6_capability_auth_port(token::Policy policy, token::ReplayLedgerConfig replay_config) {
  return std::make_unique<Wave6SecurityEngine>(policy, replay_config);
}

}  // namespace harnessfs::capability::w6
