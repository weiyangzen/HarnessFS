#include "harnessfs/capability/authorization/authorization.hpp"

#include "harnessfs/platform/crypto/ed25519.hpp"
#include "harnessfs/platform/crypto/types.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <mutex>
#include <string_view>

namespace harnessfs::capability::authorization {
namespace ports = platform::ports;

namespace {

std::uint64_t system_wall_clock_seconds() noexcept {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto secs = std::chrono::duration_cast<std::chrono::seconds>(now).count();
  return secs > 0 ? static_cast<std::uint64_t>(secs) : 0;
}

template <std::size_t N>
bool ct_equal_arr(const std::array<std::uint8_t, N>& a,
                  const std::array<std::uint8_t, N>& b) noexcept {
  return platform::crypto::constant_time_equal(
      std::span<const platform::crypto::Byte>(a),
      std::span<const platform::crypto::Byte>(b));
}

template <class T>
bool all_zero(const T& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](auto byte) { return byte == 0; });
}

std::optional<ports::CapabilityOperation> to_port_operation(
    token::Operation op) noexcept {
  switch (op) {
    case token::Operation::lookup:
    case token::Operation::enumerate_directory:
    case token::Operation::read_attributes:
      return ports::CapabilityOperation::read_metadata;
    case token::Operation::read_data:
      return ports::CapabilityOperation::read_data;
    case token::Operation::mutate_directory:
      return ports::CapabilityOperation::write_metadata;
    case token::Operation::mutate_file:
      return ports::CapabilityOperation::write_data;
    case token::Operation::store_extent:
      return ports::CapabilityOperation::stage_shard;
    case token::Operation::repair_extent:
      return ports::CapabilityOperation::seal_shard;
    case token::Operation::remove_extent:
      return ports::CapabilityOperation::erase_gc;
  }
  return std::nullopt;
}

ports::VerifiedCapabilityView to_verified_view(
    const token::VerifiedCapability& cap, ports::CapabilityOperation op) {
  return {{cap.grant.token_id,
           cap.issuer,
           cap.grant.key_epoch,
           cap.grant.scope,
           op,
           cap.grant.target_ino,
           cap.grant.object,
           cap.grant.not_before_unix_seconds,
           cap.grant.expires_at_unix_seconds},
          true};
}

ports::Status verify_voter_roles(
    const ports::KeyRoleRegistry& reg,
    const std::vector<format::QuorumVoterKey>& voters) {
  for (const auto& voter : voters) {
    const auto st =
        reg.verify_public_key_role(voter.public_key, ports::KeyRole::consensus_voter);
    if (!st.ok()) {
      const auto code = st.error().code == ports::PortErrc::not_found
                            ? ports::PortErrc::unauthenticated
                            : st.error().code;
      return ports::Status::failure(code, st.error().message);
    }
  }
  return ports::Status::success();
}

}  // namespace

Gate::Gate(token::Verifier verifier, const session::StateMachine* session_sm,
           std::function<std::uint64_t()> server_clock,
           std::shared_ptr<token::ReplayLedger> replay_ledger,
           std::optional<token::AuthorityScope> expected_scope,
           const ports::KeyRoleRegistry* key_registry)
    : verifier_(std::move(verifier)),
      session_sm_(session_sm),
      server_clock_(server_clock ? std::move(server_clock)
                                 : std::function<std::uint64_t()>(system_wall_clock_seconds)),
      replay_ledger_(replay_ledger ? std::move(replay_ledger)
                                   : std::make_shared<token::ReplayLedger>()),
      expected_scope_(std::move(expected_scope)),
      key_registry_(key_registry) {}

Decision Gate::authorize(std::span<const std::byte> encoded,
                         const Request& request) const noexcept {
  if (session_sm_ == nullptr || !server_clock_) return Decision::deny;
  const std::uint64_t server_now = server_clock_();
  const auto sv = session_sm_->session(request.session);
  if (!sv || sv.value.state != session::SessionState::active ||
      server_now >= sv.value.expires_at || request.term != session_sm_->term()) {
    return Decision::deny;
  }
  const auto* scope_ptr = expected_scope_ ? &*expected_scope_ : nullptr;
  const auto cap = verifier_.verify_checked(encoded, server_now, scope_ptr);
  if (!cap) return Decision::deny;
  if (key_registry_ != nullptr &&
      !key_registry_->verify_role(cap.value().issuer, ports::KeyRole::capability_issuer).ok()) {
    return Decision::deny;
  }
  const auto& grant = cap.value().grant;
  if (!ct_equal_arr(grant.cluster, request.cluster) ||
      !ct_equal_arr(grant.principal, request.principal) ||
      !ct_equal_arr(grant.object, request.object) ||
      grant.operation != request.operation || grant.term != request.term ||
      !ct_equal_arr(grant.session.client.bytes, request.session.client.bytes) ||
      grant.session.fencing_epoch != request.session.fencing_epoch) {
    return Decision::deny;
  }
  if (replay_ledger_ != nullptr &&
      !replay_ledger_->check_and_mark(grant.token_id, grant.expires_at_unix_seconds, server_now).ok()) {
    return Decision::deny;
  }
  return Decision::allow;
}

std::size_t CapabilityAuthService::DigestHash::operator()(
    const ports::Digest256& d) const noexcept {
  return std::hash<std::string_view>{}(
      std::string_view(reinterpret_cast<const char*>(d.data()), d.size()));
}

CapabilityAuthService::CapabilityAuthService(
    token::Policy policy, token::ReplayLedgerConfig replay_config)
    : policy_(policy), replay_ledger_(replay_config) {}

ports::Result<std::unique_ptr<CapabilityAuthService>>
CapabilityAuthService::open_with_wal(const std::filesystem::path& wal_dir,
                                     token::Policy policy,
                                     token::ReplayLedgerConfig replay_config) {
  using Res = ports::Result<std::unique_ptr<CapabilityAuthService>>;
  auto wal = token::WalRevocationLog::open(wal_dir);
  if (!wal) return Res::failure(wal.error());
  auto svc = std::make_unique<CapabilityAuthService>(policy, replay_config);
  svc->wal_revocations_ = std::move(wal).value();
  svc->min_cluster_epoch_ = svc->wal_revocations_->min_cluster_epoch();
  for (const auto& [id, epoch] : svc->wal_revocations_->revoked_issuers()) {
    svc->revoked_issuers_[id] = epoch;
  }
  return Res::success(std::move(svc));
}

ports::Status CapabilityAuthService::configure_local_receipt_signer(
    const ports::ScopedKeyDescriptor& descriptor,
    platform::crypto::FixedSecret<32> seed) {
  if (descriptor.role != ports::KeyRole::node_receipt) {
    return ports::Status::failure(ports::PortErrc::key_role_violation,
                                  "local receipt signer requires KeyRole::node_receipt");
  }
  if (all_zero(seed.view())) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "receipt signing seed must be non-zero");
  }
  auto derived = platform::crypto::ed25519_from_seed(seed);
  if (!derived || !ct_equal_arr(derived.value().public_key, descriptor.public_key)) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "receipt signing seed mismatches descriptor public key");
  }
  if (auto st = register_key_role(descriptor); !st.ok()) return st;
  std::unique_lock lock(mu_);
  local_receipt_key_id_ = descriptor.key_id;
  local_receipt_key_epoch_ = descriptor.key_epoch;
  local_receipt_scope_ = descriptor.scope;
  local_receipt_seed_ = std::move(seed);
  has_local_receipt_signer_ = true;
  return ports::Status::success();
}

ports::Status CapabilityAuthService::register_key_role(
    const ports::ScopedKeyDescriptor& descriptor) {
  std::unique_lock lock(mu_);
  if (revoked_issuers_.contains(descriptor.key_id)) {
    return ports::Status::failure(ports::PortErrc::revoked_key,
                                  "key_id was previously revoked");
  }
  if (auto st = registry_.register_key(descriptor); !st.ok()) return st;
  registered_key_ids_[descriptor.public_key] = descriptor.key_id;
  if (descriptor.role == ports::KeyRole::capability_issuer) {
    issuer_keys_[descriptor.key_id] = descriptor;
  } else if (descriptor.role == ports::KeyRole::node_receipt) {
    receipt_keys_[descriptor.key_id] = descriptor;
  }
  return ports::Status::success();
}

ports::Status CapabilityAuthService::revoke_issuer(
    const ports::Digest256& issuer_id, std::uint64_t revoke_epoch) {
  if (all_zero(issuer_id) || revoke_epoch == 0) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "invalid issuer_id or revoke_epoch");
  }
  std::unique_lock lock(mu_);
  if (wal_revocations_) {
    auto st = wal_revocations_->record_revocation(issuer_id, revoke_epoch);
    if (!st.ok()) return st;
  }
  auto& slot = revoked_issuers_[issuer_id];
  if (revoke_epoch > slot) slot = revoke_epoch;
  if (revoke_epoch > min_cluster_epoch_) min_cluster_epoch_ = revoke_epoch;
  const auto reg_st = registry_.revoke_key(issuer_id);
  if (!reg_st.ok() && reg_st.error().code != ports::PortErrc::not_found &&
      reg_st.error().code != ports::PortErrc::revoked_key) {
    return reg_st;
  }
  return ports::Status::success();
}

ports::Status CapabilityAuthService::apply_committed_hfsc_revoke(
    const format::RaftCommandV2& cmd, std::uint64_t commit_index,
    std::uint64_t term, std::uint64_t durable_commit_index,
    security::ca::StateMachine* ca_sm) {
  if (commit_index == 0 || term == 0 || commit_index > durable_commit_index) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "invalid or uncommitted HFSC revoke");
  }
  const auto parsed = token::parse_hfsc_revoke_command(cmd);
  if (parsed.kind == token::HfscRevokeKind::invalid) {
    return ports::Status::failure(ports::PortErrc::invalid_argument,
                                  "malformed HFSC 24 payload");
  }
  if (ca_sm != nullptr) {
    const auto st = ca_sm->apply_committed(cmd, commit_index, term, durable_commit_index);
    if (!st) {
      return ports::Status::failure(ports::PortErrc::conflict,
                                    std::string(security::ca::to_string(st.code)));
    }
  }
  if (parsed.kind == token::HfscRevokeKind::revoke_serial) {
    return ports::Status::success();
  }
  return revoke_issuer(parsed.issuer_id, commit_index);
}

std::uint64_t CapabilityAuthService::min_cluster_epoch() const noexcept {
  std::shared_lock lock(mu_);
  return min_cluster_epoch_;
}

ports::Result<token::VerifiedCapability>
CapabilityAuthService::verify_capability_decoded(
    std::span<const ports::Byte> token_bytes, std::uint64_t now_s,
    const ports::AuthorityScope& expected_scope) const {
  using Res = ports::Result<token::VerifiedCapability>;
  if (token_bytes.size() != token::kEncodedSize) {
    return Res::failure(ports::PortErrc::unauthenticated, "invalid capability token size");
  }
  const std::span<const std::byte> byte_span{
      reinterpret_cast<const std::byte*>(token_bytes.data()), token_bytes.size()};
  token::Ed25519Signature sig{};
  auto decoded = token::decode_token_v2(byte_span, sig);
  if (!decoded) return Res::failure(ports::PortErrc::unauthenticated, "malformed token");
  const auto& cap = *decoded;

  ports::ScopedKeyDescriptor issuer_desc{};
  {
    std::shared_lock lock(mu_);
    if (revoked_issuers_.contains(cap.issuer)) {
      return Res::failure(ports::PortErrc::revoked_key, "capability issuer is revoked");
    }
    if (min_cluster_epoch_ != 0 && cap.grant.scope.authority_epoch < min_cluster_epoch_) {
      return Res::failure(ports::PortErrc::stale_epoch, "capability authority epoch fenced");
    }
    const auto role_st = registry_.verify_role(cap.issuer, ports::KeyRole::capability_issuer);
    if (!role_st.ok()) {
      const auto code = role_st.error().code == ports::PortErrc::not_found
                            ? ports::PortErrc::unauthenticated
                            : role_st.error().code;
      return Res::failure(code, role_st.error().message);
    }
    const auto it = issuer_keys_.find(cap.issuer);
    if (it == issuer_keys_.end()) {
      return Res::failure(ports::PortErrc::unauthenticated, "issuer key not registered");
    }
    issuer_desc = it->second;
  }

  if (auto st = registry_.verify_public_key_role(issuer_desc.public_key,
                                                 ports::KeyRole::capability_issuer);
      !st.ok()) {
    return Res::failure(st.error());
  }
  if (cap.grant.key_epoch != issuer_desc.key_epoch) {
    return Res::failure(ports::PortErrc::stale_epoch, "capability key_epoch mismatch");
  }
  if (!ct_equal_arr(cap.grant.scope.cluster_uuid, issuer_desc.scope.cluster_uuid) ||
      !ct_equal_arr(cap.grant.scope.cell_uuid, issuer_desc.scope.cell_uuid) ||
      !ct_equal_arr(cap.grant.scope.authority_scope_id,
                    issuer_desc.scope.authority_scope_id) ||
      cap.grant.scope.authority_epoch < issuer_desc.scope.authority_epoch) {
    return Res::failure(ports::PortErrc::permission_denied, "issuer scope mismatch");
  }
  if (!ct_equal_arr(cap.grant.scope.cluster_uuid, expected_scope.cluster_uuid) ||
      !ct_equal_arr(cap.grant.scope.cell_uuid, expected_scope.cell_uuid) ||
      !ct_equal_arr(cap.grant.scope.authority_scope_id,
                    expected_scope.authority_scope_id)) {
    return Res::failure(ports::PortErrc::permission_denied, "expected scope mismatch");
  }
  if (cap.grant.scope.authority_epoch < expected_scope.authority_epoch) {
    return Res::failure(ports::PortErrc::stale_epoch, "capability authority epoch stale");
  }

  const auto digest = token::capability_v2_signing_digest(byte_span.first(token::kSignedSize));
  if (!platform::crypto::ed25519_verify(
          issuer_desc.public_key, std::span<const platform::crypto::Byte>(digest), sig)) {
    return Res::failure(ports::PortErrc::unauthenticated, "invalid Ed25519 signature");
  }
  if (!token::valid_grant(cap.grant, policy_) ||
      !to_port_operation(cap.grant.operation).has_value()) {
    return Res::failure(ports::PortErrc::permission_denied, "grant violates policy");
  }
  const std::uint64_t skew =
      std::min(policy_.max_clock_skew_seconds, token::Policy::kDefaultClockSkewSeconds);
  if (!token::within_clock_window(cap.grant, now_s, skew)) {
    return Res::failure(ports::PortErrc::stale_epoch, "capability outside time window");
  }
  return Res::success(std::move(*decoded));
}

ports::Result<ports::VerifiedCapabilityView>
CapabilityAuthService::verify_capability(
    std::span<const ports::Byte> token_bytes, std::uint64_t now_s,
    const ports::AuthorityScope& expected_scope) {
  using Res = ports::Result<ports::VerifiedCapabilityView>;
  auto dec = verify_capability_decoded(token_bytes, now_s, expected_scope);
  if (!dec) return Res::failure(dec.error());
  const auto op = to_port_operation(dec.value().grant.operation);
  if (!op) {
    return Res::failure(ports::PortErrc::permission_denied, "invalid capability operation");
  }
  return Res::success(to_verified_view(dec.value(), *op));
}

ports::Status CapabilityAuthService::check_and_mark_replay(
    std::span<const ports::Byte, 16> token_id, std::uint64_t expires_at_s,
    std::uint64_t now_s) {
  return replay_ledger_.check_and_mark(token_id, expires_at_s, now_s);
}

ports::Result<format::DurableReceiptV2> CapabilityAuthService::sign_receipt_v2(
    const format::DurableReceiptV2& unsigned_receipt) {
  using Res = ports::Result<format::DurableReceiptV2>;
  std::shared_lock lock(mu_);
  if (!has_local_receipt_signer_) {
    return Res::failure(ports::PortErrc::unauthenticated, "local node_receipt key absent");
  }
  if (revoked_issuers_.contains(local_receipt_key_id_)) {
    return Res::failure(ports::PortErrc::revoked_key, "receipt key revoked");
  }
  if (auto st = registry_.verify_role(local_receipt_key_id_, ports::KeyRole::node_receipt);
      !st.ok()) {
    return Res::failure(st.error());
  }
  if (!ct_equal_arr(unsigned_receipt.cluster_uuid, local_receipt_scope_.cluster_uuid)) {
    return Res::failure(ports::PortErrc::permission_denied, "receipt cluster mismatch");
  }
  if (unsigned_receipt.signer_key_epoch != local_receipt_key_epoch_) {
    return Res::failure(ports::PortErrc::stale_epoch, "receipt signer_key_epoch mismatch");
  }
  auto signed_res = format::sign_receipt_v2(unsigned_receipt, local_receipt_seed_.view());
  return signed_res ? Res::success(std::move(signed_res).value())
                    : Res::failure(ports::PortErrc::invalid_argument, "sign_receipt_v2 failed");
}

ports::Status CapabilityAuthService::verify_receipt_v2(
    const format::DurableReceiptV2& receipt) const {
  if (all_zero(receipt.ed25519_sig)) {
    return ports::Status::failure(ports::PortErrc::unauthenticated, "empty receipt sig");
  }
  std::vector<token::PublicKey> pubkeys;
  bool saw_revoked = false, saw_role_violation = false;
  {
    std::shared_lock lock(mu_);
    for (const auto& [key_id, desc] : receipt_keys_) {
      if (!ct_equal_arr(desc.scope.cluster_uuid, receipt.cluster_uuid) ||
          desc.key_epoch != receipt.signer_key_epoch) {
        continue;
      }
      if (revoked_issuers_.contains(key_id)) {
        saw_revoked = true;
        continue;
      }
      const auto role_st = registry_.verify_role(desc.key_id, ports::KeyRole::node_receipt);
      if (!role_st.ok()) {
        saw_revoked |= (role_st.error().code == ports::PortErrc::revoked_key);
        saw_role_violation |= (role_st.error().code == ports::PortErrc::key_role_violation);
        continue;
      }
      pubkeys.push_back(desc.public_key);
    }
  }
  for (const auto& pk : pubkeys) {
    if (format::verify_receipt_v2_signature(receipt, pk)) {
      return ports::Status::success();
    }
  }
  if (saw_role_violation) {
    return ports::Status::failure(ports::PortErrc::key_role_violation, "wrong receipt key role");
  }
  if (saw_revoked) {
    return ports::Status::failure(ports::PortErrc::revoked_key, "receipt key revoked");
  }
  return ports::Status::failure(ports::PortErrc::unauthenticated, "receipt verification failed");
}

ports::Status CapabilityAuthService::verify_quorum_cert_v21(
    const ports::QuorumCertVerifyInput& input) const {
  {
    std::shared_lock lock(mu_);
    auto check_voters = [&](const std::vector<format::QuorumVoterKey>& voters) {
      for (const auto& v : voters) {
        if (const auto it = registered_key_ids_.find(v.public_key);
            it != registered_key_ids_.end() &&
            revoked_issuers_.contains(it->second)) {
          return ports::Status::failure(ports::PortErrc::revoked_key, "voter revoked");
        }
      }
      return verify_voter_roles(registry_, voters);
    };
    if (auto st = check_voters(input.old_config.voters); !st.ok()) return st;
    if (input.new_config.has_value()) {
      if (auto st = check_voters(input.new_config->voters); !st.ok()) return st;
    }
  }
  const auto err = format::verify_quorum_cert_v21(
      input.cert, input.expected_payload_digest, input.old_config,
      input.new_config, input.committed_features);
  return err.code == format::FormatErrc::none
             ? ports::Status::success()
             : ports::Status::failure(ports::PortErrc::unauthenticated, "QuorumCertV21 invalid");
}

ports::Status CapabilityAuthService::authorize_fenced_action(
    const ports::VerifiedCapabilityView& capability,
    ports::CapabilityOperation required_op, std::uint64_t current_epoch) const {
  if (!capability.verified) {
    return ports::Status::failure(ports::PortErrc::unauthenticated, "unverified capability");
  }
  if (capability.grant.operation != required_op) {
    return ports::Status::failure(ports::PortErrc::permission_denied, "operation mismatch");
  }
  std::uint64_t min_epoch = current_epoch;
  {
    std::shared_lock lock(mu_);
    if (revoked_issuers_.contains(capability.grant.issuer_id)) {
      return ports::Status::failure(ports::PortErrc::revoked_key, "issuer revoked");
    }
    min_epoch = std::max(min_epoch, min_cluster_epoch_);
  }
  const auto role_st =
      registry_.verify_role(capability.grant.issuer_id, ports::KeyRole::capability_issuer);
  if (!role_st.ok()) {
    const auto code = role_st.error().code == ports::PortErrc::not_found
                          ? ports::PortErrc::unauthenticated
                          : role_st.error().code;
    return ports::Status::failure(code, role_st.error().message);
  }
  return capability.grant.scope.authority_epoch < min_epoch
             ? ports::Status::failure(ports::PortErrc::stale_epoch, "authority epoch fenced")
             : ports::Status::success();
}

ports::Status CapabilityAuthService::authorize_session_action(
    std::span<const ports::Byte> token_bytes,
    const session::StateMachine& session_sm,
    const session::SessionToken& session_token, session::Term term,
    std::uint64_t server_now_s, const ports::AuthorityScope& expected_scope,
    ports::CapabilityOperation required_op) {
  const auto sv = session_sm.session(session_token);
  if (!sv || sv.value.state != session::SessionState::active ||
      server_now_s >= sv.value.expires_at || term != session_sm.term()) {
    return ports::Status::failure(ports::PortErrc::stale_term, "session invalid or expired");
  }
  auto dec = verify_capability_decoded(token_bytes, server_now_s, expected_scope);
  if (!dec) return ports::Status::failure(dec.error());
  const auto& cap = dec.value();
  if (cap.grant.term != term) {
    return ports::Status::failure(ports::PortErrc::stale_term, "capability term mismatch");
  }
  if (!ct_equal_arr(cap.grant.session.client.bytes, session_token.client.bytes) ||
      cap.grant.session.fencing_epoch != session_token.fencing_epoch) {
    return ports::Status::failure(ports::PortErrc::permission_denied,
                                  "capability session mismatch");
  }
  const auto op = to_port_operation(cap.grant.operation);
  if (!op) {
    return ports::Status::failure(ports::PortErrc::permission_denied, "invalid capability operation");
  }
  const auto view = to_verified_view(cap, *op);
  if (auto st = authorize_fenced_action(view, required_op, expected_scope.authority_epoch);
      !st.ok()) {
    return st;
  }
  return check_and_mark_replay(view.grant.token_id, view.grant.expires_at_s, server_now_s);
}

ports::ReplayLedgerStats CapabilityAuthService::replay_stats() const noexcept {
  return replay_ledger_.stats();
}

}  // namespace harnessfs::capability::authorization
