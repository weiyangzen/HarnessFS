#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cerrno>
#include <limits>
#include <mutex>
#include <set>

namespace harnessfs::namespace_core::w6 {
namespace {

using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;
using platform::ports::AuthorityScope;
using platform::ports::Digest256;
using platform::ports::MetadataApplyRequest;
using platform::ports::MetadataApplyResult;
using platform::ports::Uuid;

inline constexpr std::uint8_t kW6TagRepoQuotaUsage = 0x40;
inline constexpr std::uint8_t kW6TagOpenPinWorkspace = 0x41;
inline constexpr std::uint32_t kTxnFlagAllowInternalRef = 1U << 31U;

template <class T>
PR<T> fail_res(PE code, int err_no, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err_no));
  pe.sys_errno = err_no;
  return PR<T>::failure(std::move(pe));
}
PS fail_st(PE code, int err_no, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err_no));
  pe.sys_errno = err_no;
  return PS::failure(std::move(pe));
}

[[nodiscard]] KvBytes to_kv(std::span<const format::Byte> b) {
  KvBytes out(b.size());
  for (std::size_t i = 0; i != b.size(); ++i) out[i] = static_cast<std::byte>(b[i]);
  return out;
}
[[nodiscard]] std::span<const format::Byte> as_u8(std::span<const std::byte> s) noexcept {
  return {reinterpret_cast<const format::Byte*>(s.data()), s.size()};
}

[[nodiscard]] KvBytes w6_repo_quota_key(const Uuid& repo_id) {
  KvBytes k; kv_codec::append_u8(k, kW6TagRepoQuotaUsage); kv_codec::append_u8(k, 16U); kv_codec::append_raw(k, repo_id); return k;
}
[[nodiscard]] KvBytes encode_repo_quota(const W6RepoQuotaUsageV22& u) {
  format::Writer w(48);
  w.fixed(u.repository_id); w.u64(u.quota_limit_bytes); w.u64(u.repo_dedup_raw_bytes); w.u64(u.artifact_dedup_raw_bytes); w.u64(u.logical_bytes);
  return to_kv(w.bytes());
}
[[nodiscard]] PR<W6RepoQuotaUsageV22> decode_repo_quota(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8(in)); W6RepoQuotaUsageV22 u;
  if (!rd.fixed(u.repository_id) || !rd.u64(u.quota_limit_bytes) || !rd.u64(u.repo_dedup_raw_bytes) ||
      !rd.u64(u.artifact_dedup_raw_bytes) || !rd.u64(u.logical_bytes) || rd.remaining() != 0U) {
    return PR<W6RepoQuotaUsageV22>::failure(PE::corrupt_data, "corrupt w6 repo quota");
  }
  return PR<W6RepoQuotaUsageV22>::success(u);
}
[[nodiscard]] KvBytes w6_open_pin_workspace_key(std::uint32_t slot_id, std::uint64_t slot_gen) {
  KvBytes k; kv_codec::append_u8(k, kW6TagOpenPinWorkspace); kv_codec::append_be32(k, slot_id); kv_codec::append_be64(k, slot_gen); return k;
}

[[nodiscard]] bool has_ref_prefix_conflict(const std::set<std::string>& active_refs) {
  if (active_refs.size() < 2U) return false;
  auto it = active_refs.begin();
  for (auto next = std::next(it); next != active_refs.end(); ++it, ++next) {
    if (next->size() > it->size() && next->compare(0U, it->size(), *it) == 0 && (*next)[it->size()] == '/') return true;
  }
  return false;
}

[[nodiscard]] bool apply_signed_delta(std::uint64_t cur, std::int64_t delta, std::uint64_t& out) noexcept {
  if (delta >= 0) {
    const auto add = static_cast<std::uint64_t>(delta);
    if (add > std::numeric_limits<std::uint64_t>::max() - cur) return false;
    out = cur + add;
    return true;
  }
  const std::uint64_t sub = (delta == std::numeric_limits<std::int64_t>::min())
                                ? (static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) + 1ULL)
                                : static_cast<std::uint64_t>(-delta);
  out = (sub >= cur) ? 0ULL : (cur - sub);
  return true;
}

}  // namespace

Wave6MetadataStateMachine::Wave6MetadataStateMachine(
    std::shared_ptr<KvEngine9Cf> kv, std::shared_ptr<UnifiedMetadataStateMachine> base_sm, W6AuthoritySuperStateV22 super)
    : kv_(std::move(kv)), base_sm_(std::move(base_sm)), super_(std::move(super)) {}

PR<std::shared_ptr<Wave6MetadataStateMachine>> Wave6MetadataStateMachine::open(
    std::shared_ptr<KvEngine9Cf> kv, W6StateMachineConfig config) {
  if (!kv) return fail_res<std::shared_ptr<Wave6MetadataStateMachine>>(PE::invalid_argument, EINVAL, "null KvEngine9Cf");
  if (((config.supported_feature_mask | config.initial_committed_feature_mask) & format::w6::kRetiredFeatureMask) != 0ULL ||
      !format::feature_implications_satisfied(config.initial_committed_feature_mask) ||
      (config.initial_committed_feature_mask & ~config.supported_feature_mask) != 0ULL) {
    return fail_res<std::shared_ptr<Wave6MetadataStateMachine>>(PE::unsupported_feature, ENOTSUP, "invalid Wave-6 feature mask");
  }
  const std::uint64_t base_mask = config.initial_committed_feature_mask & format::kCommunityV2FullMask;
  auto base_res = UnifiedMetadataStateMachine::open(
      kv, config.authority_scope, base_mask == 0ULL ? format::kCommunityV2FullMask : base_mask);
  if (!base_res) return PR<std::shared_ptr<Wave6MetadataStateMachine>>::failure(base_res.error());

  W6AuthoritySuperStateV22 sup;
  auto raw_sup = kv->get(CfId::cf_version_refs, w6_authority_super_key());
  if (!raw_sup) return PR<std::shared_ptr<Wave6MetadataStateMachine>>::failure(raw_sup.error());
  if (raw_sup.value().has_value()) {
    auto dec = decode_w6_authority_super(*raw_sup.value());
    if (!dec) return PR<std::shared_ptr<Wave6MetadataStateMachine>>::failure(dec.error());
    sup = dec.value();
    if ((sup.committed_feature_mask & ~config.supported_feature_mask) != 0ULL ||
        (sup.committed_feature_mask & format::w6::kRetiredFeatureMask) != 0ULL) {
      return fail_res<std::shared_ptr<Wave6MetadataStateMachine>>(PE::unsupported_feature, ENOTSUP, "unsupported persisted features");
    }
    sup.supported_feature_mask = config.supported_feature_mask;
  } else {
    sup.cluster_uuid = format::detail::all_zero(config.cluster_uuid) ? base_res.value()->super_state().cluster_uuid : config.cluster_uuid;
    sup.owner_cell_uuid = config.owner_cell_uuid;
    sup.authority_scope_id = config.authority_scope.authority_scope_id;
    sup.authority_epoch = config.authority_scope.authority_epoch == 0ULL ? 1ULL : config.authority_scope.authority_epoch;
    sup.supported_feature_mask = config.supported_feature_mask;
    sup.committed_feature_mask = config.initial_committed_feature_mask;
    sup.pending_v20_erases_drained = config.initial_pending_v20_erases_drained;
    sup.activation_state = format::w6::is_hfgp_v21_mandated(sup.committed_feature_mask)
                               ? format::w6::Wave6ActivationState::activation_committed
                               : format::w6::Wave6ActivationState::idle;
    platform::crypto::Blake3Hasher h;
    h.update("HFS-W6-SUPER-GENESIS-v2.2"); h.update(sup.cluster_uuid); h.update(sup.authority_scope_id); h.update_le64(sup.committed_feature_mask);
    sup.w6_state_digest = h.finalize();
    KvWriteBatch init_batch;
    init_batch.put(CfId::cf_version_refs, w6_authority_super_key(), encode_w6_authority_super(sup));
    if (auto st = kv->write_batch(init_batch, true); !st) return PR<std::shared_ptr<Wave6MetadataStateMachine>>::failure(st.error());
  }
  return PR<std::shared_ptr<Wave6MetadataStateMachine>>::success(std::shared_ptr<Wave6MetadataStateMachine>(
      new Wave6MetadataStateMachine(std::move(kv), std::move(base_res.value()), std::move(sup))));
}

PR<std::shared_ptr<Wave6MetadataStateMachine>> Wave6MetadataStateMachine::open_path(
    const std::filesystem::path& dir, W6StateMachineConfig config, KvEngineOptions options) {
  auto kv = KvEngine9Cf::open_durable(dir, options);
  return kv ? open(std::move(kv.value()), std::move(config))
            : PR<std::shared_ptr<Wave6MetadataStateMachine>>::failure(kv.error());
}

PS Wave6MetadataStateMachine::verify_scope_locked(const AuthorityScope& scope, bool check_epoch) const {
  if (!format::detail::all_zero(super_.authority_scope_id) && scope.authority_scope_id != super_.authority_scope_id) {
    return fail_st(PE::permission_denied, EACCES, "authority_scope mismatch");
  }
  if (!format::detail::all_zero(super_.owner_cell_uuid) && !format::detail::all_zero(scope.cell_uuid) &&
      scope.cell_uuid != super_.owner_cell_uuid) {
    return fail_st(PE::permission_denied, EXDEV, "cross-cell write rejected");
  }
  if (check_epoch && scope.authority_epoch != 0ULL && scope.authority_epoch != super_.authority_epoch) {
    return fail_st(PE::stale_epoch, ESTALE, "stale authority_epoch");
  }
  return PS::success();
}

bool Wave6MetadataStateMachine::is_object_tombstoned_locked(const Digest256& object_id, std::uint64_t generation) const {
  if (format::detail::all_zero(object_id)) return false;
  auto raw = kv_->get(CfId::cf_version_refs, w6_logical_tombstone_key(object_id, generation));
  return (raw && raw.value().has_value()) || (external_tombstone_fn_ && external_tombstone_fn_(object_id, generation));
}

PR<std::optional<W6StoredIdempotencyValueV22>> Wave6MetadataStateMachine::load_idempotency_locked(
    const format::w6::TxnIdempotencyKeyV22& key) const {
  auto raw = kv_->get(CfId::cf_version_refs, w6_idempotency_5key(key));
  if (!raw) return PR<std::optional<W6StoredIdempotencyValueV22>>::failure(raw.error());
  if (!raw.value().has_value()) return PR<std::optional<W6StoredIdempotencyValueV22>>::success(std::nullopt);
  auto dec = decode_w6_idempotency_value(*raw.value());
  return dec ? PR<std::optional<W6StoredIdempotencyValueV22>>::success(std::move(dec.value()))
             : PR<std::optional<W6StoredIdempotencyValueV22>>::failure(dec.error());
}

PR<std::uint64_t> Wave6MetadataStateMachine::load_client_idempotency_floor_locked(
    const format::w6::TxnIdempotencyKeyV22& key) const {
  auto raw = kv_->get(CfId::cf_version_refs, w6_idempotency_client_floor_key(
      key.authority_scope, key.session_incarnation, key.principal_id, key.client_uuid));
  if (!raw) return PR<std::uint64_t>::failure(raw.error());
  if (!raw.value().has_value()) return PR<std::uint64_t>::success(0ULL);
  std::size_t off = 0; std::uint64_t floor_seq = 0;
  return (kv_codec::read_le64(*raw.value(), off, floor_seq) && off == raw.value()->size())
             ? PR<std::uint64_t>::success(floor_seq)
             : PR<std::uint64_t>::failure(PE::corrupt_data, "corrupt client idempotency floor");
}

void Wave6MetadataStateMachine::advance_rolling_digest_locked(
    std::uint16_t tag, std::uint64_t seq, const Digest256& item, KvWriteBatch& batch) {
  platform::crypto::Blake3Hasher h;
  h.update("HFS-W6-ROLLING-STATE-v2.2"); h.update(super_.w6_state_digest); h.update_le16(tag); h.update_le64(seq); h.update(item);
  super_.w6_state_digest = h.finalize();
  batch.put(CfId::cf_version_refs, w6_authority_super_key(), encode_w6_authority_super(super_));
}

PR<platform::ports::w6::TxnIdempotencyRecordV22> Wave6MetadataStateMachine::lookup_txn_idempotency_step0(
    const format::w6::TxnIdempotencyKeyV22& key) const {
  if (format::detail::all_zero(key.authority_scope) || key.session_incarnation == 0ULL ||
      format::detail::all_zero(key.principal_id) || format::detail::all_zero(key.client_uuid) || key.request_sequence == 0ULL) {
    return fail_res<platform::ports::w6::TxnIdempotencyRecordV22>(PE::invalid_argument, EINVAL, "invalid 5-key");
  }
  std::shared_lock lk(mu_);
  auto stored = load_idempotency_locked(key);
  if (!stored) return PR<platform::ports::w6::TxnIdempotencyRecordV22>::failure(stored.error());
  if (!stored.value().has_value()) return PR<platform::ports::w6::TxnIdempotencyRecordV22>::success({.exists = false});
  return PR<platform::ports::w6::TxnIdempotencyRecordV22>::success(
      {true, stored.value()->request_digest, stored.value()->committed_result_bytes});
}

PR<W6IngressPrecheckVerdict> Wave6MetadataStateMachine::ingress_precheck_certified_root_txn(
    const AuthorityScope& scope, const format::w6::CertifiedRootTxnEntryV22& entry) const {
  if (entry.bundle.updates.size() > format::w6::kMaxApplyRefUpdates ||
      entry.bundle.kv_deltas.size() > format::w6::kMaxApplyKvDeltas) {
    return fail_res<W6IngressPrecheckVerdict>(PE::invalid_argument, E2BIG, "ApplyBundle exceeds batch cap");
  }
  auto req_digest = format::w6::compute_certified_root_txn_request_digest_v22(entry.header, entry.bundle);
  if (!req_digest) {
    return fail_res<W6IngressPrecheckVerdict>(
        PE::invalid_argument, req_digest.error().code == format::FormatErrc::size_limit ? E2BIG : EINVAL,
        "invalid or oversized CertifiedRootTxnEntryV22");
  }
  const auto key = format::w6::make_txn_idempotency_key_v22(entry.header, entry.bundle);
  std::shared_lock lk(mu_);
  if (entry.header.authority_scope != scope.authority_scope_id) {
    return fail_res<W6IngressPrecheckVerdict>(PE::permission_denied, EACCES, "header.authority_scope != scope");
  }
  if (auto st = verify_scope_locked(scope, /*check_epoch=*/false); !st) {
    return PR<W6IngressPrecheckVerdict>::failure(st.error());
  }
  // Step-0 pre-precondition check BEFORE mutable CAS / policy / epoch / quota!
  auto stored = load_idempotency_locked(key);
  if (!stored) return PR<W6IngressPrecheckVerdict>::failure(stored.error());
  if (stored.value().has_value()) {
    if (stored.value()->request_digest != req_digest.value()) {
      return fail_res<W6IngressPrecheckVerdict>(PE::conflict, EEXIST, "IDEMPOTENCY_PAYLOAD_MISMATCH at Step-0 ingress");
    }
    auto dec = decode_certified_txn_commit_result(stored.value()->committed_result_bytes);
    return dec ? PR<W6IngressPrecheckVerdict>::success({true, req_digest.value(), std::move(dec.value())})
               : PR<W6IngressPrecheckVerdict>::failure(dec.error());
  }
  auto floor_res = load_client_idempotency_floor_locked(key);
  if (!floor_res) return PR<W6IngressPrecheckVerdict>::failure(floor_res.error());
  if (key.request_sequence <= floor_res.value()) {
    return fail_res<W6IngressPrecheckVerdict>(PE::stale_epoch, ESTALE, "IDEMPOTENCY_BELOW_RETENTION_FLOOR");
  }
  const auto verdict = format::w6::validate_sparse_opcode_v22(
      static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::certified_root_txn),
      super_.supported_feature_mask, super_.committed_feature_mask);
  if (verdict.status != format::w6::W6OpcodeStatus::admitted) {
    return fail_res<W6IngressPrecheckVerdict>(PE::unsupported_feature, ENOTSUP, "kRepositoryDagFeature uncommitted");
  }
  for (const auto& kv : entry.bundle.kv_deltas) {
    if (!is_valid_w6_bundle_kv_key(kv.cf_id, kv.key)) {
      return fail_res<W6IngressPrecheckVerdict>(PE::invalid_argument, EINVAL, "invalid 0x40..0x48 key in ApplyBundle");
    }
  }
  return PR<W6IngressPrecheckVerdict>::success({false, req_digest.value(), {}});
}

PR<std::vector<format::w6::ApplyKvDeltaV22>> Wave6MetadataStateMachine::canonicalize_apply_kv_deltas(
    std::vector<format::w6::ApplyKvDeltaV22> deltas) {
  if (deltas.size() > format::w6::kMaxApplyKvDeltas) {
    return fail_res<std::vector<format::w6::ApplyKvDeltaV22>>(PE::invalid_argument, E2BIG, "kv_deltas > 4096");
  }
  std::sort(deltas.begin(), deltas.end(), [](const auto& a, const auto& b) {
    return a.cf_id != b.cf_id ? (a.cf_id < b.cf_id)
                              : std::lexicographical_compare(a.key.begin(), a.key.end(), b.key.begin(), b.key.end());
  });
  for (std::size_t i = 0; i != deltas.size(); ++i) {
    if (!is_valid_w6_bundle_kv_key(deltas[i].cf_id, deltas[i].key) ||
        (deltas[i].op == format::w6::ApplyKvOp::del && !deltas[i].value.empty()) ||
        (i != 0U && deltas[i - 1].cf_id == deltas[i].cf_id && deltas[i - 1].key == deltas[i].key)) {
      return fail_res<std::vector<format::w6::ApplyKvDeltaV22>>(PE::invalid_argument, EINVAL, "noncanonical/dup kv_delta");
    }
  }
  return PR<std::vector<format::w6::ApplyKvDeltaV22>>::success(std::move(deltas));
}

PR<MetadataApplyResult> Wave6MetadataStateMachine::apply_certified_root_txn(
    const AuthorityScope& scope, platform::ports::RaftLogIndex raft_index, platform::ports::RaftTerm term,
    const format::w6::CertifiedRootTxnEntryV22& entry) {
  auto req_digest_res = format::w6::compute_certified_root_txn_request_digest_v22(entry.header, entry.bundle);
  if (!req_digest_res) {
    return fail_res<MetadataApplyResult>(
        PE::invalid_argument, req_digest_res.error().code == format::FormatErrc::size_limit ? E2BIG : EINVAL,
        "noncanonical or oversized CertifiedRootTxnEntryV22");
  }
  const Digest256 req_digest = req_digest_res.value();
  const auto idemp_key = format::w6::make_txn_idempotency_key_v22(entry.header, entry.bundle);

  std::unique_lock lk(mu_);
  if (entry.header.authority_scope != scope.authority_scope_id) {
    return fail_res<MetadataApplyResult>(PE::permission_denied, EACCES, "entry.header.authority_scope != scope");
  }
  if (auto st = verify_scope_locked(scope, /*check_epoch=*/false); !st) {
    return PR<MetadataApplyResult>::failure(st.error());
  }

  // STEP 0: Atomic 5-element idempotency lookup FIRST before mutable preconditions!
  auto stored_idemp = load_idempotency_locked(idemp_key);
  if (!stored_idemp) return PR<MetadataApplyResult>::failure(stored_idemp.error());
  if (stored_idemp.value().has_value()) {
    if (stored_idemp.value()->request_digest != req_digest) {
      return fail_res<MetadataApplyResult>(PE::conflict, EEXIST, "IDEMPOTENCY_PAYLOAD_MISMATCH at Raft apply Step-0");
    }
    return PR<MetadataApplyResult>::success(
        {stored_idemp.value()->committed_index, stored_idemp.value()->state_digest, stored_idemp.value()->committed_result_bytes});
  }
  auto floor_res = load_client_idempotency_floor_locked(idemp_key);
  if (!floor_res) return PR<MetadataApplyResult>::failure(floor_res.error());
  if (idemp_key.request_sequence <= floor_res.value()) {
    return fail_res<MetadataApplyResult>(PE::stale_epoch, ESTALE, "IDEMPOTENCY_BELOW_RETENTION_FLOOR");
  }

  const auto verdict = format::w6::validate_sparse_opcode_v22(
      static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::certified_root_txn),
      super_.supported_feature_mask, super_.committed_feature_mask);
  if (verdict.status != format::w6::W6OpcodeStatus::admitted) {
    return fail_res<MetadataApplyResult>(PE::unsupported_feature, ENOTSUP, "kRepositoryDagFeature uncommitted");
  }
  if (raft_index == 0ULL || raft_index <= super_.last_applied_index) {
    return fail_res<MetadataApplyResult>(PE::conflict, EINVAL, "non-monotonic RaftLogIndex");
  }
  if (term < super_.last_applied_term) {
    return fail_res<MetadataApplyResult>(PE::stale_epoch, ESTALE, "regressive RaftTerm");
  }
  if (entry.header.authority_epoch != super_.authority_epoch ||
      (scope.authority_epoch != 0ULL && scope.authority_epoch != super_.authority_epoch)) {
    return fail_res<MetadataApplyResult>(PE::stale_epoch, ESTALE, "authority_epoch mismatch");
  }

  auto repo_raw = kv_->get(CfId::cf_version_refs, w6_repo_descriptor_key(entry.header.repository_id));
  if (!repo_raw) return PR<MetadataApplyResult>::failure(repo_raw.error());
  if (!repo_raw.value().has_value()) return fail_res<MetadataApplyResult>(PE::not_found, ENOENT, "repository not found");
  auto repo_dec = decode_w6_repo_record(*repo_raw.value());
  if (!repo_dec) return PR<MetadataApplyResult>::failure(repo_dec.error());
  const W6RepositoryRecordV22& repo = repo_dec.value();

  if (repo.authority_scope != super_.authority_scope_id ||
      (!format::detail::all_zero(super_.owner_cell_uuid) && !format::detail::all_zero(repo.owner_cell_uuid) &&
       repo.owner_cell_uuid != super_.owner_cell_uuid)) {
    return fail_res<MetadataApplyResult>(PE::permission_denied, EXDEV, "cross-cell repository write rejected");
  }
  if (entry.header.expected_policy_root != repo.policy_root || entry.header.expected_security_root != repo.security_root) {
    return fail_res<MetadataApplyResult>(PE::conflict, EAGAIN, "CAS_CONFLICT: policy/security root changed");
  }

  std::map<std::pair<CfId, KvBytes>, std::optional<KvBytes>> bundle_kv;
  for (const auto& kv : entry.bundle.kv_deltas) {
    if (!is_valid_w6_bundle_kv_key(kv.cf_id, kv.key)) {
      return fail_res<MetadataApplyResult>(PE::invalid_argument, EINVAL, "invalid 0x40..0x48 key in ApplyBundle");
    }
    const auto cf = static_cast<CfId>(kv.cf_id);
    KvBytes kbytes = to_kv(kv.key);
    if (kv.op == format::w6::ApplyKvOp::put) {
      KvBytes vbytes = to_kv(kv.value);
      if (cf == CfId::cf_version_refs && kv.key.size() >= 36U && kv.key[0] == kW6TagCommitAndObjectStore) {
        const std::uint8_t sub = kv.key[1];
        if (sub == kW6SubHfdtNode) {
          auto nd = format::w6::decode_hfdt_v21(kv.value);
          if (!nd) {
            return fail_res<MetadataApplyResult>(
                PE::invalid_argument, nd.error().code == format::FormatErrc::size_limit ? EOVERFLOW : EINVAL, "bad HFDT");
          }
          auto tid = format::w6::compute_hfdt_tree_id_v21(nd.value());
          if (!tid || w6_hfdt_node_key(tid.value()) != kbytes || is_object_tombstoned_locked(tid.value(), 1ULL) ||
              (!format::detail::all_zero(nd.value().target_digest) && is_object_tombstoned_locked(nd.value().target_digest, 1ULL))) {
            return fail_res<MetadataApplyResult>(PE::conflict, ESTALE, "embedded HFDT mismatch or tombstoned");
          }
        } else if (sub == kW6SubHfcmCommit) {
          auto cm = format::w6::decode_hfcm_v21(kv.value, super_.supported_feature_mask, super_.committed_feature_mask);
          if (!cm) return fail_res<MetadataApplyResult>(PE::invalid_argument, EINVAL, "bad embedded HFCM");
          auto cid = format::w6::compute_hfcm_commit_id_v21(cm.value());
          if (!cid || w6_hfcm_commit_key(repo.repository_id, cid.value()) != kbytes || is_object_tombstoned_locked(cid.value(), 1ULL)) {
            return fail_res<MetadataApplyResult>(PE::conflict, ESTALE, "embedded HFCM mismatch or tombstoned");
          }
        } else if (sub == kW6SubBlobBinding) {
          auto bb = decode_w6_blob_binding(vbytes);
          if (!bb) return PR<MetadataApplyResult>::failure(bb.error());
          if (w6_blob_binding_key(bb.value().blob_cid) != kbytes ||
              is_object_tombstoned_locked(bb.value().blob_cid, bb.value().object_generation) ||
              is_object_tombstoned_locked(bb.value().hfmb_manifest_root, bb.value().object_generation)) {
            return fail_res<MetadataApplyResult>(PE::conflict, ESTALE, "embedded BlobBinding mismatch or tombstoned");
          }
        }
      }
      bundle_kv[{cf, std::move(kbytes)}] = std::move(vbytes);
    } else {
      bundle_kv[{cf, std::move(kbytes)}] = std::nullopt;
    }
  }

  const auto get_merged_kv = [&](CfId cf, const KvBytes& k) -> PR<std::optional<KvBytes>> {
    const auto it = bundle_kv.find({cf, k});
    return it != bundle_kv.end() ? PR<std::optional<KvBytes>>::success(it->second) : kv_->get(cf, k);
  };
  const HfdtNodeLookupFn zero_io_hfdt_lookup = [&](const Digest256& tree_id) -> PR<format::w6::HfdtNodeV21> {
    auto raw = get_merged_kv(CfId::cf_version_refs, w6_hfdt_node_key(tree_id));
    if (!raw) return PR<format::w6::HfdtNodeV21>::failure(raw.error());
    if (!raw.value().has_value()) return fail_res<format::w6::HfdtNodeV21>(PE::not_found, ENOENT, "missing HFDT node");
    auto dec = format::w6::decode_hfdt_v21(as_u8(*raw.value()));
    return dec ? PR<format::w6::HfdtNodeV21>::success(std::move(dec.value()))
               : fail_res<format::w6::HfdtNodeV21>(PE::corrupt_data, dec.error().code == format::FormatErrc::size_limit ? EOVERFLOW : EINVAL, "corrupt HFDT");
  };
  const auto zero_io_commit_lookup = [&](const Digest256& commit_id) -> PR<format::w6::CommitRecordV21> {
    auto raw = get_merged_kv(CfId::cf_version_refs, w6_hfcm_commit_key(entry.header.repository_id, commit_id));
    if (!raw) return PR<format::w6::CommitRecordV21>::failure(raw.error());
    if (!raw.value().has_value()) return fail_res<format::w6::CommitRecordV21>(PE::not_found, ENOENT, "missing HFCM");
    auto dec = format::w6::decode_hfcm_v21(as_u8(*raw.value()), super_.supported_feature_mask, super_.committed_feature_mask);
    return dec ? PR<format::w6::CommitRecordV21>::success(std::move(dec.value()))
               : fail_res<format::w6::CommitRecordV21>(PE::corrupt_data, EINVAL, "corrupt HFCM");
  };

  if (is_object_tombstoned_locked(entry.header.staged_closure_root, 1ULL)) {
    return fail_res<MetadataApplyResult>(PE::conflict, ESTALE, "staged_closure_root is tombstoned");
  }

  std::set<std::string> active_ref_names;
  auto scan_st = kv_->scan_prefix(
      CfId::cf_version_refs, w6_ref_repo_prefix(repo.repository_id),
      [&](std::span<const std::byte> k, std::span<const std::byte> v) {
        auto rname = decode_w6_ref_name_from_key(k);
        auto rrec = decode_w6_ref_record(v);
        if (rname.has_value() && rrec && rrec.value().present) active_ref_names.insert(*rname);
        return true;
      });
  if (!scan_st) return PR<MetadataApplyResult>::failure(scan_st.error());

  std::vector<std::pair<KvBytes, W6RefProjectionRecordV22>> staged_ref_writes;
  std::vector<std::uint64_t> committed_ref_gens;
  std::vector<Digest256> committed_cids, new_d3_roots;

  for (const auto& u : entry.bundle.updates) {
    const std::string ref_name(reinterpret_cast<const char*>(u.ref_name.data()), u.ref_name.size());
    if (ref_name.starts_with("refs/hfs-internal/") && (entry.header.flags & kTxnFlagAllowInternalRef) == 0U) {
      return fail_res<MetadataApplyResult>(PE::permission_denied, EACCES, "reserved refs/hfs-internal/ denied");
    }
    if (u.expected_policy_root != repo.policy_root) {
      return fail_res<MetadataApplyResult>(PE::conflict, EAGAIN, "RefUpdateV2 expected_policy_root mismatch");
    }
    const KvBytes rkey = w6_ref_key(repo.repository_id, ref_name);
    auto cur_raw = kv_->get(CfId::cf_version_refs, rkey);
    if (!cur_raw) return PR<MetadataApplyResult>::failure(cur_raw.error());
    W6RefProjectionRecordV22 cur_ref{};
    if (cur_raw.value().has_value()) {
      auto dec = decode_w6_ref_record(*cur_raw.value());
      if (!dec) return PR<MetadataApplyResult>::failure(dec.error());
      cur_ref = dec.value();
    }

    Digest256 target_tree{};
    if (u.new_commit.has_value()) {
      if (is_object_tombstoned_locked(*u.new_commit, 1ULL)) {
        return fail_res<MetadataApplyResult>(PE::conflict, ESTALE, "new_commit is tombstoned");
      }
      auto cm_res = zero_io_commit_lookup(*u.new_commit);
      if (!cm_res) return PR<MetadataApplyResult>::failure(cm_res.error());
      const auto& cm = cm_res.value();
      if (cm.repository_id != repo.repository_id) {
        return fail_res<MetadataApplyResult>(PE::invalid_argument, EINVAL, "HFCM repository_id mismatch");
      }
      if (is_object_tombstoned_locked(cm.tree_root, 1ULL)) {
        return fail_res<MetadataApplyResult>(PE::conflict, ESTALE, "HFCM tree_root is tombstoned");
      }
      auto root_tree_node = zero_io_hfdt_lookup(cm.tree_root);
      if (!root_tree_node) return PR<MetadataApplyResult>::failure(root_tree_node.error());
      target_tree = cm.tree_root;

      const KvBytes wit_key = w6_subtree_witness_key(repo.repository_id, *u.new_commit);
      const KvBytes cm_key = w6_hfcm_commit_key(repo.repository_id, *u.new_commit);
      const bool newly_published_in_bundle =
          bundle_kv.contains({CfId::cf_version_refs, wit_key}) || bundle_kv.contains({CfId::cf_version_refs, cm_key});
      auto wit_raw = get_merged_kv(CfId::cf_version_refs, wit_key);
      if (!wit_raw) return PR<MetadataApplyResult>::failure(wit_raw.error());

      // V22-GRILL-R2-56: Verify all 3 zero-IO subtree auto-rebase guards when publishing a SUBTREE commit
      // (while allowing RefUpdateOp::create to branch/tag an already-committed SUBTREE commit snapshot).
      const bool must_verify_subtree =
          (cm.scope_kind == format::w6::HfcmScopeKind::subtree || wit_raw.value().has_value()) &&
          (newly_published_in_bundle || u.op != format::w6::RefUpdateOp::create);
      if (must_verify_subtree) {
        if (cm.scope_kind != format::w6::HfcmScopeKind::subtree || !cm.base_subtree.has_value() ||
            !wit_raw.value().has_value() || !cur_ref.present) {
          return fail_res<MetadataApplyResult>(PE::conflict, EAGAIN, "CAS_CONFLICT: incomplete subtree witness/ref");
        }
        auto wit_dec = decode_w6_subtree_witness(*wit_raw.value());
        if (!wit_dec) return PR<MetadataApplyResult>::failure(wit_dec.error());
        const auto& wit = wit_dec.value();
        const std::string cm_scope(reinterpret_cast<const char*>(cm.scope_path.data()), cm.scope_path.size());
        if (wit.commit_id != *u.new_commit || wit.scope_path != cm_scope ||
            wit.expected_base_subtree != *cm.base_subtree || wit.rebased_tree_root != cm.tree_root) {
          return fail_res<MetadataApplyResult>(PE::conflict, EINVAL, "CAS_CONFLICT: subtree witness mismatch");
        }
        if (cur_ref.tree_root != wit.expected_current_root) {
          return fail_res<MetadataApplyResult>(PE::conflict, EAGAIN, "CAS_CONFLICT: T_current != expected_current_root");
        }
        Digest256 live_scope_policy = repo.policy_root;
        auto sp_raw = get_merged_kv(CfId::cf_version_refs, w6_scope_policy_key(repo.repository_id, cm_scope));
        if (!sp_raw) return PR<MetadataApplyResult>::failure(sp_raw.error());
        if (sp_raw.value().has_value() && sp_raw.value()->size() == 32U) {
          for (std::size_t bi = 0; bi != 32U; ++bi) live_scope_policy[bi] = std::to_integer<std::uint8_t>((*sp_raw.value())[bi]);
        }
        if (wit.expected_scope_policy_digest != live_scope_policy) {
          return fail_res<MetadataApplyResult>(PE::conflict, EACCES, "CAS_CONFLICT: scope policy digest changed");
        }
        auto repl_check = replace_hfdt_subtree_zero_io(
            cur_ref.tree_root, cm_scope, cm.base_subtree, wit.replacement_subtree, zero_io_hfdt_lookup);
        if (!repl_check) return PR<MetadataApplyResult>::failure(repl_check.error());
        if (repl_check.value().new_root_tree_id != cm.tree_root) {
          return fail_res<MetadataApplyResult>(PE::conflict, EAGAIN, "CAS_CONFLICT: rebased tree_root mismatch");
        }
      }
    }

    W6RefProjectionRecordV22 next_ref = cur_ref;
    if (u.op == format::w6::RefUpdateOp::create) {
      if (cur_ref.present) return fail_res<MetadataApplyResult>(PE::conflict, EEXIST, "CAS_CONFLICT: ref exists");
      if (cur_ref.ref_generation == std::numeric_limits<std::uint64_t>::max()) {
        return fail_res<MetadataApplyResult>(PE::no_space, EOVERFLOW, "ref_generation overflow");
      }
      next_ref.present = true; next_ref.commit_id = *u.new_commit; next_ref.tree_root = target_tree;
      next_ref.ref_generation = cur_ref.ref_generation + 1ULL; next_ref.policy_root = repo.policy_root; next_ref.updated_seq = raft_index;
      active_ref_names.insert(ref_name);
      committed_ref_gens.push_back(next_ref.ref_generation); committed_cids.push_back(next_ref.commit_id);
      new_d3_roots.push_back(next_ref.commit_id); new_d3_roots.push_back(next_ref.tree_root);
    } else if (u.op == format::w6::RefUpdateOp::cas) {
      if (!cur_ref.present || cur_ref.commit_id != *u.expected_old_commit ||
          (u.expected_ref_gen != 0ULL && cur_ref.ref_generation != u.expected_ref_gen)) {
        return fail_res<MetadataApplyResult>(PE::conflict, EAGAIN, "CAS_CONFLICT: ref commit/gen mismatch");
      }
      if (cur_ref.ref_generation == std::numeric_limits<std::uint64_t>::max()) {
        return fail_res<MetadataApplyResult>(PE::no_space, EOVERFLOW, "ref_generation overflow");
      }
      next_ref.present = true; next_ref.commit_id = *u.new_commit; next_ref.tree_root = target_tree;
      next_ref.ref_generation = cur_ref.ref_generation + 1ULL; next_ref.policy_root = repo.policy_root; next_ref.updated_seq = raft_index;
      committed_ref_gens.push_back(next_ref.ref_generation); committed_cids.push_back(next_ref.commit_id);
      new_d3_roots.push_back(next_ref.commit_id); new_d3_roots.push_back(next_ref.tree_root);
    } else {
      if (!cur_ref.present || cur_ref.commit_id != *u.expected_old_commit ||
          (u.expected_ref_gen != 0ULL && cur_ref.ref_generation != u.expected_ref_gen)) {
        return fail_res<MetadataApplyResult>(PE::conflict, EAGAIN, "CAS_CONFLICT: DELETE ref mismatch");
      }
      if (cur_ref.protected_no_delete) {
        return fail_res<MetadataApplyResult>(PE::permission_denied, EACCES, "cannot delete protected ref");
      }
      if (cur_ref.ref_generation == std::numeric_limits<std::uint64_t>::max()) {
        return fail_res<MetadataApplyResult>(PE::no_space, EOVERFLOW, "ref_generation overflow");
      }
      next_ref.present = false; next_ref.commit_id = {}; next_ref.tree_root = {};
      next_ref.ref_generation = cur_ref.ref_generation + 1ULL; next_ref.updated_seq = raft_index;
      active_ref_names.erase(ref_name);
      committed_ref_gens.push_back(next_ref.ref_generation); committed_cids.push_back(Digest256{});
    }
    staged_ref_writes.emplace_back(rkey, next_ref);
  }

  if (has_ref_prefix_conflict(active_ref_names)) {
    return fail_res<MetadataApplyResult>(PE::conflict, EISDIR, "ref file/directory prefix conflict");
  }
  if (compute_w6_pin_delta_root(entry.bundle.pin_delta_bytes) != entry.header.root_pin_delta) {
    return fail_res<MetadataApplyResult>(PE::invalid_argument, EINVAL, "root_pin_delta mismatch");
  }
  auto pin_deltas_res = decode_w6_pin_delta_batch(entry.bundle.pin_delta_bytes);
  if (!pin_deltas_res) return PR<MetadataApplyResult>::failure(pin_deltas_res.error());

  if (compute_w6_quota_delta_root(entry.bundle.quota_delta_bytes) != entry.header.quota_delta) {
    return fail_res<MetadataApplyResult>(PE::invalid_argument, EINVAL, "quota_delta mismatch");
  }
  auto quota_deltas_res = decode_w6_quota_delta_batch(entry.bundle.quota_delta_bytes);
  if (!quota_deltas_res) return PR<MetadataApplyResult>::failure(quota_deltas_res.error());

  std::map<Uuid, W6RepoQuotaUsageV22> staged_quotas;
  for (const auto& qd : quota_deltas_res.value()) {
    auto it = staged_quotas.find(qd.repository_id);
    if (it == staged_quotas.end()) {
      W6RepoQuotaUsageV22 cur_q{.repository_id = qd.repository_id};
      if (qd.repository_id == repo.repository_id) cur_q.quota_limit_bytes = repo.quota_limit_bytes;
      auto qraw = kv_->get(CfId::cf_quota_ledger, w6_repo_quota_key(qd.repository_id));
      if (!qraw) return PR<MetadataApplyResult>::failure(qraw.error());
      if (qraw.value().has_value()) {
        auto qdec = decode_repo_quota(*qraw.value());
        if (!qdec) return PR<MetadataApplyResult>::failure(qdec.error());
        cur_q = qdec.value();
        if (qd.repository_id == repo.repository_id && repo.quota_limit_bytes != 0ULL) cur_q.quota_limit_bytes = repo.quota_limit_bytes;
      }
      it = staged_quotas.emplace(qd.repository_id, cur_q).first;
    }
    auto& q = it->second;
    if (!apply_signed_delta(q.repo_dedup_raw_bytes, qd.repo_dedup_raw_delta_bytes, q.repo_dedup_raw_bytes) ||
        !apply_signed_delta(q.artifact_dedup_raw_bytes, qd.artifact_dedup_raw_delta_bytes, q.artifact_dedup_raw_bytes) ||
        !apply_signed_delta(q.logical_bytes, qd.logical_delta_bytes, q.logical_bytes) ||
        q.artifact_dedup_raw_bytes > std::numeric_limits<std::uint64_t>::max() - q.repo_dedup_raw_bytes) {
      return fail_res<MetadataApplyResult>(PE::no_space, EOVERFLOW, "repo quota overflow");
    }
    if (q.quota_limit_bytes != 0ULL && q.total_raw_bytes() > q.quota_limit_bytes) {
      return fail_res<MetadataApplyResult>(PE::no_space, ENOSPC, "repository deduplicated quota limit exceeded");
    }
  }

  KvWriteBatch batch;
  for (const auto& kv : entry.bundle.kv_deltas) {
    const auto cf = static_cast<CfId>(kv.cf_id);
    if (kv.op == format::w6::ApplyKvOp::put) batch.put(cf, to_kv(kv.key), to_kv(kv.value));
    else batch.del(cf, to_kv(kv.key));
  }
  for (const auto& [rkey, rval] : staged_ref_writes) {
    batch.put(CfId::cf_version_refs, rkey, encode_w6_ref_record(rval));
  }

  std::vector<Digest256> new_d2_roots;
  for (auto pd : pin_deltas_res.value()) {
    if (pd.op == W6PinDeltaOp::pin_workspace_root) {
      if (pd.workspace.overlay_slot_id == 0U || format::detail::all_zero(pd.workspace.workspace_uuid) ||
          format::detail::all_zero(pd.workspace.base_commit_id) || format::detail::all_zero(pd.workspace.base_tree_id)) {
        return fail_res<MetadataApplyResult>(PE::invalid_argument, EINVAL, "invalid workspace-root pin");
      }
      pd.workspace.pinned_seq = raft_index; pd.workspace.active = true;
      const KvBytes enc_ws = encode_w6_workspace_pin(pd.workspace);
      batch.put(CfId::cf_version_refs, w6_workspace_uuid_key(pd.workspace.repository_id, pd.workspace.workspace_uuid), enc_ws);
      batch.put(CfId::cf_version_refs, w6_workspace_slot_key(pd.workspace.overlay_slot_id), enc_ws);
      batch.put(CfId::cf_open_pins, w6_open_pin_workspace_key(pd.workspace.overlay_slot_id, pd.workspace.slot_generation), enc_ws);
      new_d2_roots.push_back(pd.workspace.base_commit_id); new_d2_roots.push_back(pd.workspace.base_tree_id);
    } else if (pd.op == W6PinDeltaOp::unpin_workspace_root) {
      pd.workspace.active = false;
      batch.put(CfId::cf_version_refs, w6_workspace_uuid_key(pd.workspace.repository_id, pd.workspace.workspace_uuid),
                encode_w6_workspace_pin(pd.workspace));
      batch.del(CfId::cf_version_refs, w6_workspace_slot_key(pd.workspace.overlay_slot_id));
      batch.del(CfId::cf_open_pins, w6_open_pin_workspace_key(pd.workspace.overlay_slot_id, pd.workspace.slot_generation));
    } else if (pd.op == W6PinDeltaOp::stage_pending_closure) {
      format::Writer cw(4U + pd.closure_objects.size() * 32U);
      cw.u32(static_cast<std::uint32_t>(pd.closure_objects.size()));
      for (const auto& obj : pd.closure_objects) { cw.fixed(obj); new_d3_roots.push_back(obj); }
      batch.put(CfId::cf_version_refs, w6_pending_closure_key(repo.repository_id, pd.closure_root), to_kv(cw.bytes()));
      new_d3_roots.push_back(pd.closure_root);
    } else if (pd.op == W6PinDeltaOp::clear_pending_closure) {
      batch.del(CfId::cf_version_refs, w6_pending_closure_key(repo.repository_id, pd.closure_root));
    }
  }
  for (const auto& [qid, qusage] : staged_quotas) {
    batch.put(CfId::cf_quota_ledger, w6_repo_quota_key(qid), encode_repo_quota(qusage));
  }

  KvBytes seq_val; kv_codec::append_le64(seq_val, raft_index);
  for (const auto& r : new_d2_roots) {
    if (!format::detail::all_zero(r)) batch.put(CfId::cf_open_pins, w6_typed_dirty_root_key(2U, raft_index, r), seq_val);
  }
  new_d3_roots.push_back(entry.header.staged_closure_root);
  for (const auto& r : new_d3_roots) {
    if (!format::detail::all_zero(r)) batch.put(CfId::cf_open_pins, w6_typed_dirty_root_key(3U, raft_index, r), seq_val);
  }

  super_.last_applied_index = raft_index; super_.last_applied_term = term;
  advance_rolling_digest_locked(0x0100U, raft_index, req_digest, batch);

  platform::ports::w6::CertifiedRootTxnCommitResult commit_res{
      raft_index, term, req_digest, std::move(committed_ref_gens), std::move(committed_cids)};
  const auto res_bytes = encode_certified_txn_commit_result(commit_res);

  W6StoredIdempotencyValueV22 idemp_val{req_digest, raft_index, term, super_.w6_state_digest, res_bytes};
  const KvBytes k5 = w6_idempotency_5key(idemp_key);
  batch.put(CfId::cf_version_refs, k5, encode_w6_idempotency_value(idemp_val));
  batch.put(CfId::cf_version_refs, w6_idempotency_seq_index_key(raft_index, idemp_key), k5);

  if (auto st = kv_->write_batch(batch, false); !st) return PR<MetadataApplyResult>::failure(st.error());
  return PR<MetadataApplyResult>::success({raft_index, super_.w6_state_digest, res_bytes});
}

PR<MetadataApplyResult> Wave6MetadataStateMachine::apply_committed(const MetadataApplyRequest& request) {
  const std::uint16_t op = request.command.opcode;
  if (op <= 27U) {
    const auto super_snap = w6_super_state();
    const auto verdict = format::w6::validate_sparse_opcode_v22(
        op, super_snap.supported_feature_mask, super_snap.committed_feature_mask);
    if (verdict.status != format::w6::W6OpcodeStatus::admitted) {
      return fail_res<MetadataApplyResult>(PE::unsupported_feature, ENOTSUP, "opcode rejected by feature lattice");
    }
    return base_sm_->apply_committed(request);
  }
  if (op == static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::certified_root_txn)) {
    auto decoded = format::w6::decode_certified_root_txn_entry_v22(request.command.body);
    if (!decoded) {
      return fail_res<MetadataApplyResult>(
          PE::invalid_argument, decoded.error().code == format::FormatErrc::size_limit ? E2BIG : EINVAL,
          "failed to decode 0x0100 CertifiedRootTxnEntryV22");
    }
    return apply_certified_root_txn(request.scope, request.raft_index, request.term, decoded.value());
  }
  if (op == static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::w6_feature_activation_cas)) {
    auto cas = format::w6::decode_feature_activation_cas_v22(request.command.body);
    if (!cas) return fail_res<MetadataApplyResult>(PE::invalid_argument, EINVAL, "bad 0x0083 payload");
    auto next_mask = apply_feature_activation_cas(request.scope, cas.value(), request.raft_index);
    if (!next_mask) return PR<MetadataApplyResult>::failure(next_mask.error());
    format::Writer rw(8); rw.u64(next_mask.value());
    return PR<MetadataApplyResult>::success({request.raft_index, w6_super_state().w6_state_digest, std::move(rw).take()});
  }

  std::unique_lock lk(mu_);
  const auto verdict = format::w6::validate_sparse_opcode_v22(op, super_.supported_feature_mask, super_.committed_feature_mask);
  if (verdict.status == format::w6::W6OpcodeStatus::unknown_command) {
    return fail_res<MetadataApplyResult>(PE::invalid_argument, EINVAL, "unassigned sparse HFSC opcode");
  }
  if (verdict.status != format::w6::W6OpcodeStatus::admitted) {
    return fail_res<MetadataApplyResult>(PE::unsupported_feature, ENOTSUP, "retired/uncommitted Wave-6 opcode");
  }
  if (auto st = verify_scope_locked(request.scope); !st) return PR<MetadataApplyResult>::failure(st.error());

  if (const auto hit = custom_handlers_.find(op); hit != custom_handlers_.end()) {
    KvWriteBatch batch;
    auto hres = hit->second(request, *kv_, batch, super_.committed_feature_mask);
    if (!hres) return PR<MetadataApplyResult>::failure(hres.error());
    super_.last_applied_index = std::max(super_.last_applied_index, request.raft_index);
    super_.last_applied_term = std::max(super_.last_applied_term, request.term);
    platform::crypto::Blake3Hasher dh; dh.update("HFS-W6-CUSTOM-OP-v2.2"); dh.update_le16(op); dh.update(request.command.body);
    advance_rolling_digest_locked(op, request.raft_index, dh.finalize(), batch);
    if (auto st = kv_->write_batch(batch, false); !st) return PR<MetadataApplyResult>::failure(st.error());
    return PR<MetadataApplyResult>::success({request.raft_index, super_.w6_state_digest, std::move(hres.value())});
  }
  return fail_res<MetadataApplyResult>(PE::unsupported_feature, ENOTSUP, "no Wave-6 handler registered");
}

PR<W6PreparedSubtreeRebase> Wave6MetadataStateMachine::prepare_subtree_rebase_commit(
    const Uuid& repo_id, const Digest256& expected_current_root, std::string_view scope_path,
    const Digest256& expected_base_subtree, const Digest256& replacement_subtree,
    std::span<const std::pair<Digest256, format::w6::HfdtNodeV21>> staged_replacement_nodes,
    format::w6::CommitRecordV21 commit_template) const {
  std::shared_lock lk(mu_);
  auto repo_raw = kv_->get(CfId::cf_version_refs, w6_repo_descriptor_key(repo_id));
  if (!repo_raw) return PR<W6PreparedSubtreeRebase>::failure(repo_raw.error());
  if (!repo_raw.value().has_value()) return fail_res<W6PreparedSubtreeRebase>(PE::not_found, ENOENT, "repo not found");
  auto repo_dec = decode_w6_repo_record(*repo_raw.value());
  if (!repo_dec) return PR<W6PreparedSubtreeRebase>::failure(repo_dec.error());

  std::map<Digest256, format::w6::HfdtNodeV21> staged_map;
  for (const auto& [nid, n] : staged_replacement_nodes) staged_map.emplace(nid, n);
  const HfdtNodeLookupFn lookup = [&](const Digest256& tid) -> PR<format::w6::HfdtNodeV21> {
    if (const auto it = staged_map.find(tid); it != staged_map.end()) return PR<format::w6::HfdtNodeV21>::success(it->second);
    auto raw = kv_->get(CfId::cf_version_refs, w6_hfdt_node_key(tid));
    if (!raw) return PR<format::w6::HfdtNodeV21>::failure(raw.error());
    if (!raw.value().has_value()) return fail_res<format::w6::HfdtNodeV21>(PE::not_found, ENOENT, "HFDT node missing");
    auto dec = format::w6::decode_hfdt_v21(as_u8(*raw.value()));
    return dec ? PR<format::w6::HfdtNodeV21>::success(std::move(dec.value()))
               : fail_res<format::w6::HfdtNodeV21>(PE::corrupt_data, EINVAL, "corrupt HFDT");
  };

  auto repl = replace_hfdt_subtree_zero_io(expected_current_root, scope_path, expected_base_subtree, replacement_subtree, lookup);
  if (!repl) return PR<W6PreparedSubtreeRebase>::failure(repl.error());

  Digest256 scope_policy = repo_dec.value().policy_root;
  auto sp_raw = kv_->get(CfId::cf_version_refs, w6_scope_policy_key(repo_id, scope_path));
  if (!sp_raw) return PR<W6PreparedSubtreeRebase>::failure(sp_raw.error());
  if (sp_raw.value().has_value() && sp_raw.value()->size() == 32U) {
    for (std::size_t i = 0; i != 32U; ++i) scope_policy[i] = std::to_integer<std::uint8_t>((*sp_raw.value())[i]);
  }

  commit_template.repository_id = repo_id;
  commit_template.tree_root = repl.value().new_root_tree_id;
  commit_template.scope_kind = format::w6::HfcmScopeKind::subtree;
  commit_template.scope_path.assign(
      reinterpret_cast<const format::Byte*>(scope_path.data()),
      reinterpret_cast<const format::Byte*>(scope_path.data()) + scope_path.size());
  commit_template.base_subtree = expected_base_subtree;

  auto cid_res = format::w6::compute_hfcm_commit_id_v21(commit_template);
  auto cm_bytes = format::w6::encode_hfcm_v21(commit_template, super_.supported_feature_mask, super_.committed_feature_mask);
  if (!cid_res || !cm_bytes) return fail_res<W6PreparedSubtreeRebase>(PE::invalid_argument, EINVAL, "bad subtree HFCM");

  W6SubtreeRebaseWitnessV22 wit{cid_res.value(), expected_current_root, std::string(scope_path), expected_base_subtree,
                                replacement_subtree, repl.value().new_root_tree_id, scope_policy};
  std::map<KvBytes, format::Bytes> unique_cf4_puts;
  const auto put_hfdt = [&](const Digest256& nid, const format::w6::HfdtNodeV21& n) -> bool {
    auto enc = format::w6::encode_hfdt_v21(n);
    if (!enc) return false;
    unique_cf4_puts[w6_hfdt_node_key(nid)] = std::move(enc.value());
    return true;
  };
  for (const auto& [nid, n] : staged_replacement_nodes) {
    if (!put_hfdt(nid, n)) return fail_res<W6PreparedSubtreeRebase>(PE::invalid_argument, EINVAL, "HFDT encode fail");
  }
  for (const auto& [nid, n] : repl.value().new_spine_nodes) {
    if (!put_hfdt(nid, n)) return fail_res<W6PreparedSubtreeRebase>(PE::invalid_argument, EINVAL, "spine encode fail");
  }
  unique_cf4_puts[w6_hfcm_commit_key(repo_id, cid_res.value())] = std::move(cm_bytes.value());
  const KvBytes wit_kv = encode_w6_subtree_witness(wit);
  const auto wit_sp = as_u8(wit_kv);
  unique_cf4_puts[w6_subtree_witness_key(repo_id, cid_res.value())] = format::Bytes(wit_sp.begin(), wit_sp.end());

  std::vector<format::w6::ApplyKvDeltaV22> deltas;
  deltas.reserve(unique_cf4_puts.size());
  for (auto& [k, v] : unique_cf4_puts) {
    const auto ksp = as_u8(k);
    deltas.push_back({static_cast<std::uint8_t>(CfId::cf_version_refs), format::Bytes(ksp.begin(), ksp.end()),
                      format::w6::ApplyKvOp::put, std::move(v)});
  }
  auto canon = canonicalize_apply_kv_deltas(std::move(deltas));
  return canon ? PR<W6PreparedSubtreeRebase>::success(
                     {std::move(commit_template), cid_res.value(), std::move(wit), std::move(canon.value())})
               : PR<W6PreparedSubtreeRebase>::failure(canon.error());
}

PS Wave6MetadataStateMachine::register_product_geometry(
    const AuthorityScope& scope, const format::w6::ProductRaidGeometryV22& geometry) {
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return st;
  if (format::w6::validate_sparse_opcode_v22(
          static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::product_geometry_register),
          super_.supported_feature_mask, super_.committed_feature_mask).status != format::w6::W6OpcodeStatus::admitted) {
    return fail_st(PE::unsupported_feature, ENOTSUP, "kProductRaidFeature uncommitted");
  }
  auto gid = format::w6::compute_hfpr_geometry_id(geometry);
  auto enc = format::w6::encode_hfpr_v22(geometry, super_.supported_feature_mask, super_.committed_feature_mask);
  if (!gid || !enc) return fail_st(PE::invalid_argument, EINVAL, "invalid HFPR v2.2 geometry");
  const KvBytes gkey = w6_product_geometry_key(gid.value());
  auto existing = kv_->get(CfId::cf_version_refs, gkey);
  if (!existing) return PS::failure(existing.error());
  if (existing.value().has_value()) {
    auto prev = format::w6::decode_hfpr_v22(as_u8(*existing.value()));
    return (prev && prev.value() == geometry) ? PS::success() : fail_st(PE::already_exists, EEXIST, "geometry_id conflict");
  }
  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, gkey, to_kv(enc.value()));
  advance_rolling_digest_locked(0x0300U, super_.last_applied_index, gid.value(), batch);
  return kv_->write_batch(batch, false);
}

PS Wave6MetadataStateMachine::register_product_locator_root(
    const AuthorityScope& scope, const platform::ports::w6::ProductLocatorCommitRootV22& commit_root) {
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return st;
  if (format::w6::validate_sparse_opcode_v22(
          static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::product_locator_publish),
          super_.supported_feature_mask, super_.committed_feature_mask).status != format::w6::W6OpcodeStatus::admitted) {
    return fail_st(PE::unsupported_feature, ENOTSUP, "kProductRaidFeature uncommitted");
  }
  auto ldigest = format::w6::compute_hfpx_layout_digest(commit_root.layout);
  if (!ldigest || ldigest.value() != commit_root.layout_digest || format::detail::all_zero(commit_root.receipt_merkle_root) ||
      commit_root.distinct_receipt_count == 0U || commit_root.layout.authority_scope_id != super_.authority_scope_id ||
      (!format::detail::all_zero(super_.owner_cell_uuid) && commit_root.layout.cell_uuid != super_.owner_cell_uuid)) {
    return fail_st(PE::invalid_argument, EINVAL, "invalid or cross-cell HFPX locator commit root");
  }
  auto g_raw = kv_->get(CfId::cf_version_refs, w6_product_geometry_key(commit_root.layout.geometry_id));
  if (!g_raw) return PS::failure(g_raw.error());
  if (!g_raw.value().has_value()) return fail_st(PE::not_found, ENOENT, "unregistered HFPR geometry_id");
  auto g_dec = format::w6::decode_hfpr_v22(as_u8(*g_raw.value()));
  if (!g_dec || format::w6::validate_hfpx_against_geometry(commit_root.layout, g_dec.value()).code != format::FormatErrc::none ||
      commit_root.distinct_receipt_count != g_dec.value().total_positions) {
    return fail_st(PE::invalid_argument, EINVAL, "HFPX fails geometry or complete N_c receipt requirement");
  }
  if (is_object_tombstoned_locked(commit_root.layout.object_or_container_id, commit_root.layout.object_generation)) {
    return fail_st(PE::conflict, ESTALE, "cannot publish locator for tombstoned object generation");
  }
  const KvBytes encoded = encode_w6_product_locator_root(commit_root);
  if (encoded.size() > 1024U) return fail_st(PE::invalid_argument, E2BIG, "locator root exceeds 1 KiB Raft cap");
  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, w6_product_locator_key(commit_root.layout.object_or_container_id,
                                                          commit_root.layout.object_generation,
                                                          commit_root.layout.stripe_index), encoded);
  if (commit_root.layout.container_kind == format::w6::HfpxContainerKind::packed_container_hfpc) {
    KvBytes sv; kv_codec::append_le64(sv, super_.last_applied_index + 1ULL);
    batch.put(CfId::cf_open_pins, w6_typed_dirty_root_key(5U, super_.last_applied_index + 1ULL,
                                                          commit_root.layout.object_or_container_id), sv);
  }
  advance_rolling_digest_locked(0x0301U, super_.last_applied_index, commit_root.layout_digest, batch);
  return kv_->write_batch(batch, false);
}

PR<Digest256> Wave6MetadataStateMachine::advance_transition_plan_cas(
    const AuthorityScope& scope, const std::optional<Digest256>& expected_previous_plan_digest,
    const format::w6::ProductTransitionPlanV22& next_plan) {
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return PR<Digest256>::failure(st.error());
  format::w6::W6TransitionDispatchContext tctx{static_cast<std::uint8_t>(next_plan.operation),
                                               next_plan.source_cell_uuid, next_plan.target_cell_uuid};
  const auto verdict = format::w6::validate_sparse_opcode_v22(
      static_cast<std::uint16_t>(expected_previous_plan_digest.has_value()
                                     ? format::w6::Wave6HfscOpcode::transition_phase_cas
                                     : format::w6::Wave6HfscOpcode::transition_plan_create),
      super_.supported_feature_mask, super_.committed_feature_mask, tctx);
  if (verdict.status != format::w6::W6OpcodeStatus::admitted) {
    return fail_res<Digest256>(PE::unsupported_feature, ENOTSUP, "HFPT rejected by feature lattice/cell context");
  }
  auto enc = format::w6::encode_hfpt_v22(next_plan, super_.supported_feature_mask, super_.committed_feature_mask);
  if (!enc) return fail_res<Digest256>(PE::invalid_argument, EINVAL, "invalid HFPT v2.2 transition plan");
  platform::crypto::Blake3Hasher ph;
  ph.update(format::w6::kHfptV22Domain);
  ph.update(std::span<const format::Byte>(enc.value().data() + format::detail::kFramePrefixSize, format::w6::kHfptV22PayloadSize));
  const Digest256 plan_digest = ph.finalize();

  const KvBytes pkey = w6_transition_plan_key(next_plan.plan_uuid);
  auto cur_raw = kv_->get(CfId::cf_version_refs, pkey);
  if (!cur_raw) return PR<Digest256>::failure(cur_raw.error());

  if (!expected_previous_plan_digest.has_value()) {
    if (cur_raw.value().has_value() || next_plan.phase != format::w6::HfptPhase::planned ||
        next_plan.revision != 1ULL || !format::detail::all_zero(next_plan.previous_plan_digest)) {
      return fail_res<Digest256>(PE::conflict, EEXIST, "new HFPT must start at phase=0, revision=1");
    }
    KvBytes all_pfx; kv_codec::append_u8(all_pfx, kW6TagTopologyAndIdempotency); kv_codec::append_u8(all_pfx, kW6SubTransitionPlanHfpt);
    bool token_conflict = false;
    (void)kv_->scan_prefix(CfId::cf_version_refs, all_pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
      auto p = format::w6::decode_hfpt_v22(as_u8(v));
      if (p && p.value().phase != format::w6::HfptPhase::done && p.value().phase != format::w6::HfptPhase::aborted &&
          p.value().reservation_token == next_plan.reservation_token) {
        token_conflict = true; return false;
      }
      return true;
    });
    if (token_conflict) return fail_res<Digest256>(PE::conflict, EBUSY, "reservation_token conflict");
  } else {
    if (!cur_raw.value().has_value()) return fail_res<Digest256>(PE::not_found, ENOENT, "HFPT plan not found");
    auto prev_dec = format::w6::decode_hfpt_v22(as_u8(*cur_raw.value()));
    if (!prev_dec) return fail_res<Digest256>(PE::corrupt_data, EIO, "corrupt stored HFPT");
    platform::crypto::Blake3Hasher pvh;
    pvh.update(format::w6::kHfptV22Domain);
    pvh.update(as_u8(*cur_raw.value()).subspan(format::detail::kFramePrefixSize, format::w6::kHfptV22PayloadSize));
    const Digest256 actual_prev = pvh.finalize();
    if (actual_prev != *expected_previous_plan_digest || next_plan.previous_plan_digest != actual_prev ||
        next_plan.revision != prev_dec.value().revision + 1ULL ||
        next_plan.reservation_token != prev_dec.value().reservation_token ||
        !format::w6::is_legal_hfpt_phase_transition(prev_dec.value().phase, next_plan.phase)) {
      return fail_res<Digest256>(PE::conflict, EAGAIN, "HFPT transition table or CAS rejected");
    }
  }

  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, pkey, to_kv(enc.value()));
  if (next_plan.phase != format::w6::HfptPhase::done && next_plan.phase != format::w6::HfptPhase::aborted) {
    const std::uint64_t rseq = super_.last_applied_index + 1ULL;
    KvBytes sv; kv_codec::append_le64(sv, rseq);
    for (const auto& d5 : {plan_digest, next_plan.source_manifest_root, next_plan.target_manifest_root, next_plan.coverage_and_delta_root}) {
      if (!format::detail::all_zero(d5)) batch.put(CfId::cf_open_pins, w6_typed_dirty_root_key(5U, rseq, d5), sv);
    }
  }
  advance_rolling_digest_locked(0x0303U, super_.last_applied_index, plan_digest, batch);
  if (auto st = kv_->write_batch(batch, false); !st) return PR<Digest256>::failure(st.error());
  return PR<Digest256>::success(plan_digest);
}

PS Wave6MetadataStateMachine::record_typed_dirty_root(
    std::uint16_t slot_index_0_to_5, const Digest256& root_digest, std::uint64_t raft_seq) {
  if (slot_index_0_to_5 >= format::kGcReferenceFenceCount || format::detail::all_zero(root_digest) || raft_seq == 0ULL) {
    return fail_st(PE::invalid_argument, EINVAL, "invalid typed dirty-root args");
  }
  std::unique_lock lk(mu_);
  KvWriteBatch batch; KvBytes val; kv_codec::append_le64(val, raft_seq);
  batch.put(CfId::cf_open_pins, w6_typed_dirty_root_key(slot_index_0_to_5, raft_seq, root_digest), val);
  return kv_->write_batch(batch, false);
}

PR<std::uint64_t> Wave6MetadataStateMachine::resolve_hfdt_occurrence_rank(
    const Digest256& root_tree_id, std::string_view relative_path) const {
  auto res = resolve_hfdt_entry(root_tree_id, relative_path);
  return res ? PR<std::uint64_t>::success(res.value().preorder_occurrence_rank) : PR<std::uint64_t>::failure(res.error());
}

PR<HfdtResolvedPathV21> Wave6MetadataStateMachine::resolve_hfdt_entry(
    const Digest256& root_tree_id, std::string_view relative_path) const {
  std::shared_lock lk(mu_);
  const HfdtNodeLookupFn lookup = [&](const Digest256& tid) -> PR<format::w6::HfdtNodeV21> {
    auto raw = kv_->get(CfId::cf_version_refs, w6_hfdt_node_key(tid));
    if (!raw) return PR<format::w6::HfdtNodeV21>::failure(raw.error());
    if (!raw.value().has_value()) return fail_res<format::w6::HfdtNodeV21>(PE::not_found, ENOENT, "HFDT missing");
    auto dec = format::w6::decode_hfdt_v21(as_u8(*raw.value()));
    return dec ? PR<format::w6::HfdtNodeV21>::success(std::move(dec.value()))
               : fail_res<format::w6::HfdtNodeV21>(PE::corrupt_data, dec.error().code == format::FormatErrc::size_limit ? EOVERFLOW : EINVAL, "bad HFDT");
  };
  return resolve_hfdt_path_and_rank(root_tree_id, relative_path, lookup);
}

PS Wave6MetadataStateMachine::create_repository(
    const AuthorityScope& scope, const W6RepositoryRecordV22& repo, std::uint64_t raft_seq) {
  if (format::detail::all_zero(repo.repository_id) || format::detail::all_zero(repo.policy_root) ||
      format::detail::all_zero(repo.security_root)) {
    return fail_st(PE::invalid_argument, EINVAL, "invalid repository record");
  }
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return st;
  if (repo.authority_scope != super_.authority_scope_id ||
      (!format::detail::all_zero(super_.owner_cell_uuid) && !format::detail::all_zero(repo.owner_cell_uuid) &&
       repo.owner_cell_uuid != super_.owner_cell_uuid)) {
    return fail_st(PE::permission_denied, EXDEV, "foreign cell/authority repository rejected");
  }
  const KvBytes rkey = w6_repo_descriptor_key(repo.repository_id);
  auto existing = kv_->get(CfId::cf_version_refs, rkey);
  if (!existing) return PS::failure(existing.error());
  if (existing.value().has_value()) return fail_st(PE::already_exists, EEXIST, "repository exists");
  W6RepositoryRecordV22 stored = repo; stored.created_seq = raft_seq;
  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, rkey, encode_w6_repo_record(stored));
  batch.put(CfId::cf_quota_ledger, w6_repo_quota_key(repo.repository_id),
            encode_repo_quota({repo.repository_id, repo.quota_limit_bytes, 0, 0, 0}));
  advance_rolling_digest_locked(0x0101U, raft_seq, repo.policy_root, batch);
  return kv_->write_batch(batch, false);
}

PS Wave6MetadataStateMachine::update_repository_policy(
    const AuthorityScope& scope, const Uuid& repo_id, const Digest256& new_policy_root,
    const Digest256& new_security_root, std::uint64_t raft_seq) {
  if (format::detail::all_zero(new_policy_root) || format::detail::all_zero(new_security_root)) {
    return fail_st(PE::invalid_argument, EINVAL, "zero policy/security root");
  }
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return st;
  const KvBytes rkey = w6_repo_descriptor_key(repo_id);
  auto raw = kv_->get(CfId::cf_version_refs, rkey);
  if (!raw || !raw.value().has_value()) return fail_st(PE::not_found, ENOENT, "repository not found");
  auto dec = decode_w6_repo_record(*raw.value());
  if (!dec) return PS::failure(dec.error());
  auto rec = dec.value(); rec.policy_root = new_policy_root; rec.security_root = new_security_root;
  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, rkey, encode_w6_repo_record(rec));
  advance_rolling_digest_locked(0x0101U, raft_seq, new_policy_root, batch);
  return kv_->write_batch(batch, false);
}

PS Wave6MetadataStateMachine::set_scope_policy_digest(
    const AuthorityScope& scope, const Uuid& repo_id, std::string_view scope_path, const Digest256& policy_digest) {
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return st;
  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, w6_scope_policy_key(repo_id, scope_path), to_kv(policy_digest));
  return kv_->write_batch(batch, false);
}

PS Wave6MetadataStateMachine::set_ref_delete_protection(
    const Uuid& repo_id, std::string_view ref_name, bool protected_no_delete) {
  std::unique_lock lk(mu_);
  const KvBytes rkey = w6_ref_key(repo_id, ref_name);
  auto raw = kv_->get(CfId::cf_version_refs, rkey);
  if (!raw || !raw.value().has_value()) return fail_st(PE::not_found, ENOENT, "ref not found");
  auto dec = decode_w6_ref_record(*raw.value());
  if (!dec) return PS::failure(dec.error());
  auto rec = dec.value(); rec.protected_no_delete = protected_no_delete;
  KvWriteBatch batch; batch.put(CfId::cf_version_refs, rkey, encode_w6_ref_record(rec));
  return kv_->write_batch(batch, false);
}

PS Wave6MetadataStateMachine::advance_authority_epoch(std::uint64_t new_authority_epoch) {
  std::unique_lock lk(mu_);
  if (new_authority_epoch <= super_.authority_epoch) return fail_st(PE::invalid_argument, EINVAL, "non-monotonic epoch");
  super_.authority_epoch = new_authority_epoch;
  KvWriteBatch batch; batch.put(CfId::cf_version_refs, w6_authority_super_key(), encode_w6_authority_super(super_));
  return kv_->write_batch(batch, false);
}

void Wave6MetadataStateMachine::set_pending_v20_erases_drained(bool drained) {
  std::unique_lock lk(mu_);
  super_.pending_v20_erases_drained = drained;
  KvWriteBatch batch; batch.put(CfId::cf_version_refs, w6_authority_super_key(), encode_w6_authority_super(super_));
  (void)kv_->write_batch(batch, false);
}

PR<std::uint64_t> Wave6MetadataStateMachine::apply_feature_activation_cas(
    const AuthorityScope& scope, const format::w6::Wave6FeatureActivationCasV22& cas, std::uint64_t raft_seq) {
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return PR<std::uint64_t>::failure(st.error());
  format::w6::Wave6FeatureActivationCasV22 eff = cas;
  eff.pending_v20_erases_drained = cas.pending_v20_erases_drained && super_.pending_v20_erases_drained;
  auto res = format::w6::evaluate_feature_activation_cas_v22(
      eff, super_.committed_feature_mask, super_.activation_epoch, super_.supported_feature_mask);
  if (!res) {
    const PE code = (res.error().code == format::FormatErrc::unsupported_feature) ? PE::unsupported_feature : PE::conflict;
    return fail_res<std::uint64_t>(code, code == PE::unsupported_feature ? ENOTSUP : EAGAIN, "activation CAS rejected");
  }
  super_.activation_epoch = cas.activation_epoch;
  super_.activation_state = cas.state;
  if (cas.state == format::w6::Wave6ActivationState::activation_committed) super_.committed_feature_mask = res.value();
  super_.last_applied_index = std::max(super_.last_applied_index, raft_seq);
  KvWriteBatch batch; Digest256 md{};
  for (int i = 0; i < 8; ++i) md[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((super_.committed_feature_mask >> (i * 8)) & 0xffU);
  advance_rolling_digest_locked(0x0083U, raft_seq, md, batch);
  if (auto st = kv_->write_batch(batch, false); !st) return PR<std::uint64_t>::failure(st.error());
  return PR<std::uint64_t>::success(super_.committed_feature_mask);
}

PR<Digest256> Wave6MetadataStateMachine::append_collab_event(
    const AuthorityScope& scope, const format::w6::CollabEventV21& event,
    std::span<const format::Byte> raw_payload_bytes, std::uint64_t raft_seq) {
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return PR<Digest256>::failure(st.error());
  if (format::w6::validate_sparse_opcode_v22(
          static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::collab_event_append),
          super_.supported_feature_mask, super_.committed_feature_mask).status != format::w6::W6OpcodeStatus::admitted) {
    return fail_res<Digest256>(PE::unsupported_feature, ENOTSUP, "kSignedCollaborationFeature uncommitted");
  }
  if (event.body.authority_scope != super_.authority_scope_id || event.body.authority_epoch != super_.authority_epoch) {
    return fail_res<Digest256>(PE::stale_epoch, ESTALE, "HFEV authority_scope/epoch mismatch");
  }
  if (format::w6::compute_hfev_payload_digest_v21(event.body.event_kind, raw_payload_bytes) != event.body.payload_digest) {
    return fail_res<Digest256>(PE::invalid_argument, EINVAL, "HFEV payload_digest mismatch");
  }
  auto framed = format::w6::encode_hfev_v21(event, super_.supported_feature_mask, super_.committed_feature_mask);
  auto ev_id = format::w6::compute_hfev_event_id_v21(event);
  if (!framed || !ev_id) return fail_res<Digest256>(PE::invalid_argument, EINVAL, "invalid HFEV envelope");

  const KvBytes cur_ev_key = w6_collab_event_key(event.body.repository_id, event.body.stream_id, event.body.stream_sequence);
  auto dup_chk = kv_->get(CfId::cf_version_refs, cur_ev_key);
  if (!dup_chk) return PR<Digest256>::failure(dup_chk.error());
  if (dup_chk.value().has_value()) return fail_res<Digest256>(PE::conflict, EEXIST, "duplicate HFEV stream_sequence");
  if (event.body.stream_sequence > 0ULL) {
    auto prev_raw = kv_->get(CfId::cf_version_refs, w6_collab_event_key(
        event.body.repository_id, event.body.stream_id, event.body.stream_sequence - 1ULL));
    if (!prev_raw || !prev_raw.value().has_value()) return fail_res<Digest256>(PE::conflict, EINVAL, "out-of-order HFEV");
    auto prev_ev = format::w6::decode_hfev_v21(as_u8(*prev_raw.value()));
    auto prev_id = prev_ev ? format::w6::compute_hfev_event_id_v21(prev_ev.value())
                           : format::w6::fail_res<Digest256>(format::FormatErrc::invalid_field);
    if (!prev_id || prev_id.value() != *event.body.previous_event) {
      return fail_res<Digest256>(PE::conflict, EINVAL, "HFEV previous_event linkage mismatch");
    }
  }

  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, cur_ev_key, to_kv(framed.value()));
  std::vector<Digest256> d4_roots{ev_id.value()};

  if (event.body.event_kind == format::w6::HfevEventKind::mr_created) {
    auto p = format::w6::decode_hfev_mr_created_payload(raw_payload_bytes);
    if (!p) return fail_res<Digest256>(PE::invalid_argument, EINVAL, "bad MR_CREATED");
    Digest256 htree{};
    if (auto cm = get_commit(event.body.repository_id, p.value().head_commit)) htree = cm.value().tree_root;
    W6MergeRequestProjectionV22 mr{
        event.body.repository_id, p.value().mr_id,
        std::string(reinterpret_cast<const char*>(p.value().src_ref.data()), p.value().src_ref.size()),
        std::string(reinterpret_cast<const char*>(p.value().dst_ref.data()), p.value().dst_ref.size()),
        p.value().head_commit, htree, p.value().title_digest, 1ULL, true, 0U, raft_seq};
    batch.put(CfId::cf_version_refs, w6_mr_key(event.body.repository_id, mr.mr_id), encode_w6_mr_projection(mr));
    d4_roots.push_back(mr.head_commit);
    if (!format::detail::all_zero(htree)) d4_roots.push_back(htree);
  } else if (event.body.event_kind == format::w6::HfevEventKind::mr_updated) {
    auto p = format::w6::decode_hfev_mr_updated_payload(raw_payload_bytes);
    if (!p) return fail_res<Digest256>(PE::invalid_argument, EINVAL, "bad MR_UPDATED");
    const KvBytes mkey = w6_mr_key(event.body.repository_id, p.value().mr_id);
    auto mraw = kv_->get(CfId::cf_version_refs, mkey);
    if (!mraw || !mraw.value().has_value()) return fail_res<Digest256>(PE::not_found, ENOENT, "MR not found");
    auto mdec = decode_w6_mr_projection(*mraw.value());
    if (!mdec) return PR<Digest256>::failure(mdec.error());
    auto mr = mdec.value();
    if (mr.head_commit != p.value().old_head || p.value().rev <= mr.revision) {
      return fail_res<Digest256>(PE::conflict, EAGAIN, "MR head/rev mismatch");
    }
    mr.head_commit = p.value().new_head;
    if (auto cm = get_commit(event.body.repository_id, mr.head_commit)) mr.head_tree = cm.value().tree_root;
    mr.revision = p.value().rev; mr.valid_approvals = 0U; mr.updated_seq = raft_seq;
    batch.put(CfId::cf_version_refs, mkey, encode_w6_mr_projection(mr));
    d4_roots.push_back(mr.head_commit);
  } else if (event.body.event_kind == format::w6::HfevEventKind::approval_granted) {
    auto p = format::w6::decode_hfev_approval_granted_payload(raw_payload_bytes);
    if (!p) return fail_res<Digest256>(PE::invalid_argument, EINVAL, "bad APPROVAL_GRANTED");
    batch.put(CfId::cf_version_refs, w6_approval_key(event.body.repository_id, p.value().mr_id, ev_id.value()), to_kv(raw_payload_bytes));
  } else if (event.body.event_kind == format::w6::HfevEventKind::check_completed) {
    auto p = format::w6::decode_hfev_check_completed_payload(raw_payload_bytes);
    if (!p) return fail_res<Digest256>(PE::invalid_argument, EINVAL, "bad CHECK_COMPLETED");
    W6CiCheckProjectionV22 chk{event.body.repository_id, p.value().job_id, p.value().attempt, p.value().candidate_commit,
                               p.value().candidate_tree, p.value().pipeline_digest, p.value().train_gen, p.value().lease_id,
                               p.value().exit_status, p.value().artifact_root, raft_seq};
    batch.put(CfId::cf_version_refs, w6_ci_check_key(chk.repository_id, chk.job_id, chk.attempt), encode_w6_ci_check(chk));
    d4_roots.push_back(chk.candidate_commit); d4_roots.push_back(chk.candidate_tree);
    if (chk.artifact_root.has_value()) {
      batch.put(CfId::cf_version_refs, w6_ci_artifact_key(chk.repository_id, *chk.artifact_root), to_kv(*chk.artifact_root));
      d4_roots.push_back(*chk.artifact_root);
    }
  } else if (event.body.event_kind == format::w6::HfevEventKind::train_state) {
    auto p = format::w6::decode_hfev_train_state_payload(raw_payload_bytes);
    if (!p) return fail_res<Digest256>(PE::invalid_argument, EINVAL, "bad TRAIN_STATE");
    W6MergeTrainSlotV22 slot{event.body.repository_id, p.value().train_id, p.value().train_gen, p.value().state,
                             p.value().mr_id, p.value().base_commit, p.value().spec_commit, raft_seq};
    batch.put(CfId::cf_version_refs, w6_train_slot_key(slot.repository_id, slot.train_id, slot.train_gen), encode_w6_train_slot(slot));
    d4_roots.push_back(slot.base_commit);
    if (slot.spec_commit.has_value()) d4_roots.push_back(*slot.spec_commit);
  }

  W6OutboxRecordV22 ob{event.body.repository_id, raft_seq, ev_id.value(), event.body.payload_digest, false};
  batch.put(CfId::cf_version_refs, w6_outbox_key(ob.repository_id, raft_seq, ev_id.value()), encode_w6_outbox_record(ob));
  d4_roots.push_back(ob.payload_root);

  KvBytes sv; kv_codec::append_le64(sv, raft_seq);
  for (const auto& d4 : d4_roots) {
    if (!format::detail::all_zero(d4)) batch.put(CfId::cf_open_pins, w6_typed_dirty_root_key(4U, raft_seq, d4), sv);
  }
  advance_rolling_digest_locked(0x0120U, raft_seq, ev_id.value(), batch);
  if (auto st = kv_->write_batch(batch, false); !st) return PR<Digest256>::failure(st.error());
  return PR<Digest256>::success(ev_id.value());
}

PS Wave6MetadataStateMachine::assign_cell_namespace_range(
    const AuthorityScope& scope, const W6CellNamespaceRangeV22& range) {
  if (range.path_prefix.empty() || format::detail::all_zero(range.owner_cell_uuid) ||
      format::detail::all_zero(range.authority_scope_id) || range.directory_epoch == 0ULL) {
    return fail_st(PE::invalid_argument, EINVAL, "invalid cell range owner");
  }
  std::unique_lock lk(mu_);
  if (auto st = verify_scope_locked(scope); !st) return st;
  if (format::w6::validate_sparse_opcode_v22(
          static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::namespace_range_assign_owner),
          super_.supported_feature_mask, super_.committed_feature_mask).status != format::w6::W6OpcodeStatus::admitted) {
    return fail_st(PE::unsupported_feature, ENOTSUP, "kMultiCellFederationFeature uncommitted");
  }
  KvBytes pfx; kv_codec::append_u8(pfx, kW6TagTopologyAndIdempotency); kv_codec::append_u8(pfx, kW6SubCellRangeOwner);
  bool dual_owner = false;
  (void)kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    auto r = decode_w6_cell_range(v);
    if (!r) return true;
    const auto& ex = r.value();
    if (ex.path_prefix == range.path_prefix) {
      if (range.directory_epoch <= ex.directory_epoch) { dual_owner = true; return false; }
      return true;
    }
    const bool overlap =
        (range.path_prefix.starts_with(ex.path_prefix) &&
         (range.path_prefix.size() == ex.path_prefix.size() || range.path_prefix[ex.path_prefix.size()] == '/')) ||
        (ex.path_prefix.starts_with(range.path_prefix) &&
         (ex.path_prefix.size() == range.path_prefix.size() || ex.path_prefix[range.path_prefix.size()] == '/'));
    if (overlap && ex.owner_cell_uuid != range.owner_cell_uuid) { dual_owner = true; return false; }
    return true;
  });
  if (dual_owner) return fail_st(PE::conflict, EEXIST, "dual-owner overlapping namespace range");
  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, w6_cell_range_owner_key(range.path_prefix), encode_w6_cell_range(range));
  return kv_->write_batch(batch, false);
}

void Wave6MetadataStateMachine::set_active_snapshot_floor_index(std::uint64_t snapshot_floor_index) {
  std::unique_lock lk(mu_);
  super_.active_snapshot_floor_index = snapshot_floor_index;
  KvWriteBatch batch; batch.put(CfId::cf_version_refs, w6_authority_super_key(), encode_w6_authority_super(super_));
  (void)kv_->write_batch(batch, false);
}

PR<std::size_t> Wave6MetadataStateMachine::prune_idempotency_up_to_floor(std::uint64_t target_floor_index) {
  std::unique_lock lk(mu_);
  const std::uint64_t safe_cap = super_.active_snapshot_floor_index == 0ULL
                                     ? target_floor_index
                                     : std::min(target_floor_index, super_.active_snapshot_floor_index);
  if (safe_cap <= super_.idempotency_retention_floor_index) return PR<std::size_t>::success(0U);
  KvBytes pfx; kv_codec::append_u8(pfx, kW6TagTopologyAndIdempotency); kv_codec::append_u8(pfx, kW6SubTxnIdempotencySeqIdx);
  struct PruneCandidate { KvBytes idx_key{}, k5_key{}; format::w6::TxnIdempotencyKeyV22 parsed_key{}; };
  std::vector<PruneCandidate> to_prune;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    if (k.size() < 110U) return true;
    std::size_t off = 2U; std::uint64_t cidx = 0;
    if (!kv_codec::read_be64(k, off, cidx) || cidx > safe_cap) return false;
    format::w6::TxnIdempotencyKeyV22 pk{};
    off += 2U; for (auto& b : pk.authority_scope) b = std::to_integer<std::uint8_t>(k[off++]);
    (void)kv_codec::read_be64(k, off, pk.session_incarnation);
    off += 2U; for (auto& b : pk.principal_id) b = std::to_integer<std::uint8_t>(k[off++]);
    off += 2U; for (auto& b : pk.client_uuid) b = std::to_integer<std::uint8_t>(k[off++]);
    (void)kv_codec::read_be64(k, off, pk.request_sequence);
    to_prune.push_back({KvBytes(k.begin(), k.end()), KvBytes(v.begin(), v.end()), pk});
    return true;
  });
  if (!st) return PR<std::size_t>::failure(st.error());

  std::map<KvBytes, std::uint64_t> max_pruned_seq;
  KvWriteBatch batch;
  for (const auto& c : to_prune) {
    batch.del(CfId::cf_version_refs, c.idx_key); batch.del(CfId::cf_version_refs, c.k5_key);
    auto& cur = max_pruned_seq[w6_idempotency_client_floor_key(
        c.parsed_key.authority_scope, c.parsed_key.session_incarnation, c.parsed_key.principal_id, c.parsed_key.client_uuid)];
    cur = std::max(cur, c.parsed_key.request_sequence);
  }
  for (const auto& [fkey, seq] : max_pruned_seq) {
    std::uint64_t prev_floor = 0;
    if (auto ex = kv_->get(CfId::cf_version_refs, fkey); ex && ex.value().has_value() && ex.value()->size() == 8U) {
      std::size_t off = 0; (void)kv_codec::read_le64(*ex.value(), off, prev_floor);
    }
    KvBytes fv; kv_codec::append_le64(fv, std::max(prev_floor, seq));
    batch.put(CfId::cf_version_refs, fkey, fv);
  }
  super_.idempotency_retention_floor_index = safe_cap;
  batch.put(CfId::cf_version_refs, w6_authority_super_key(), encode_w6_authority_super(super_));
  if (auto wst = kv_->write_batch(batch, false); !wst) return PR<std::size_t>::failure(wst.error());
  return PR<std::size_t>::success(to_prune.size());
}

PR<KvBytes> Wave6MetadataStateMachine::create_snapshot_image() const {
  std::shared_lock lk(mu_);
  return kv_->create_snapshot_image();
}

PS Wave6MetadataStateMachine::restore_snapshot_image(std::span<const std::byte> image) {
  std::unique_lock lk(mu_);
  std::optional<W6AuthoritySuperStateV22> incoming_super;
  const KvBytes sup_key = w6_authority_super_key();
  if (auto st = kv_codec::decode_9cf_snapshot(image, [&](CfId cf, KvBytes&& k, KvBytes&& v) {
        if (cf == CfId::cf_version_refs && k == sup_key) {
          if (auto dec = decode_w6_authority_super(v)) incoming_super = dec.value();
        }
      }); !st) return st;
  if (incoming_super.has_value() &&
      (((incoming_super->committed_feature_mask & format::w6::kRetiredFeatureMask) != 0ULL) ||
       ((incoming_super->committed_feature_mask & ~super_.supported_feature_mask) != 0ULL))) {
    return fail_st(PE::unsupported_feature, ENOTSUP, "InstallSnapshot exceeds supported_mask");
  }
  if (auto st = kv_->restore_snapshot_image(image); !st) return st;
  if (incoming_super.has_value()) {
    const std::uint64_t local_sup = super_.supported_feature_mask;
    super_ = *incoming_super; super_.supported_feature_mask = local_sup;
  }
  return PS::success();
}

void Wave6MetadataStateMachine::register_w6_command_handler(std::uint16_t opcode, W6CustomCommandHandlerFn handler) {
  std::unique_lock lk(mu_); custom_handlers_[opcode] = std::move(handler);
}
void Wave6MetadataStateMachine::set_external_tombstone_checker(W6ExternalTombstoneCheckFn fn) {
  std::unique_lock lk(mu_); external_tombstone_fn_ = std::move(fn);
}
PS Wave6MetadataStateMachine::record_logical_tombstone(
    const Digest256& object_id, std::uint64_t generation, std::uint64_t tombstone_seq) {
  if (format::detail::all_zero(object_id) || generation == 0ULL) return fail_st(PE::invalid_argument, EINVAL, "bad tombstone");
  std::unique_lock lk(mu_);
  KvWriteBatch batch; KvBytes val; kv_codec::append_le64(val, tombstone_seq);
  batch.put(CfId::cf_version_refs, w6_logical_tombstone_key(object_id, generation), val);
  return kv_->write_batch(batch, false);
}

W6AuthoritySuperStateV22 Wave6MetadataStateMachine::w6_super_state() const {
  std::shared_lock lk(mu_); return super_;
}

PR<W6RepositoryRecordV22> Wave6MetadataStateMachine::get_repository(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  auto raw = kv_->get(CfId::cf_version_refs, w6_repo_descriptor_key(repo_id));
  if (!raw) return PR<W6RepositoryRecordV22>::failure(raw.error());
  return raw.value().has_value() ? decode_w6_repo_record(*raw.value())
                                 : fail_res<W6RepositoryRecordV22>(PE::not_found, ENOENT, "repository not found");
}
PR<W6RefProjectionRecordV22> Wave6MetadataStateMachine::get_ref(const Uuid& repo_id, std::string_view ref_name) const {
  std::shared_lock lk(mu_);
  auto raw = kv_->get(CfId::cf_version_refs, w6_ref_key(repo_id, ref_name));
  if (!raw) return PR<W6RefProjectionRecordV22>::failure(raw.error());
  if (!raw.value().has_value()) return fail_res<W6RefProjectionRecordV22>(PE::not_found, ENOENT, "ref not found");
  auto dec = decode_w6_ref_record(*raw.value());
  return (dec && !dec.value().present) ? fail_res<W6RefProjectionRecordV22>(PE::not_found, ENOENT, "ref deleted") : dec;
}
PR<std::vector<std::pair<std::string, W6RefProjectionRecordV22>>> Wave6MetadataStateMachine::list_refs(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  std::vector<std::pair<std::string, W6RefProjectionRecordV22>> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, w6_ref_repo_prefix(repo_id), [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    auto nm = decode_w6_ref_name_from_key(k); auto rec = decode_w6_ref_record(v);
    if (nm.has_value() && rec && rec.value().present) out.emplace_back(std::move(*nm), rec.value());
    return true;
  });
  return st ? PR<std::vector<std::pair<std::string, W6RefProjectionRecordV22>>>::success(std::move(out))
            : PR<std::vector<std::pair<std::string, W6RefProjectionRecordV22>>>::failure(st.error());
}
PR<format::w6::CommitRecordV21> Wave6MetadataStateMachine::get_commit(const Uuid& repo_id, const Digest256& commit_id) const {
  auto raw = kv_->get(CfId::cf_version_refs, w6_hfcm_commit_key(repo_id, commit_id));
  if (!raw) return PR<format::w6::CommitRecordV21>::failure(raw.error());
  if (!raw.value().has_value()) return fail_res<format::w6::CommitRecordV21>(PE::not_found, ENOENT, "commit not found");
  auto dec = format::w6::decode_hfcm_v21(as_u8(*raw.value()));
  return dec ? PR<format::w6::CommitRecordV21>::success(std::move(dec.value()))
             : fail_res<format::w6::CommitRecordV21>(PE::corrupt_data, EINVAL, "corrupt HFCM");
}
PR<std::vector<std::pair<Digest256, format::w6::CommitRecordV21>>> Wave6MetadataStateMachine::list_commits(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  KvBytes pfx{std::byte{kW6TagCommitAndObjectStore}, std::byte{kW6SubHfcmCommit}, std::byte{16U}, std::byte{0U}};
  kv_codec::append_raw(pfx, repo_id);
  std::vector<std::pair<Digest256, format::w6::CommitRecordV21>> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto dec = format::w6::decode_hfcm_v21(as_u8(v))) {
      if (auto cid = format::w6::compute_hfcm_commit_id_v21(dec.value())) out.emplace_back(cid.value(), std::move(dec.value()));
    }
    return true;
  });
  return st ? PR<std::vector<std::pair<Digest256, format::w6::CommitRecordV21>>>::success(std::move(out))
            : PR<std::vector<std::pair<Digest256, format::w6::CommitRecordV21>>>::failure(st.error());
}
PR<format::w6::HfdtNodeV21> Wave6MetadataStateMachine::get_hfdt_node(const Digest256& tree_id) const {
  std::shared_lock lk(mu_);
  auto raw = kv_->get(CfId::cf_version_refs, w6_hfdt_node_key(tree_id));
  if (!raw) return PR<format::w6::HfdtNodeV21>::failure(raw.error());
  if (!raw.value().has_value()) return fail_res<format::w6::HfdtNodeV21>(PE::not_found, ENOENT, "HFDT not found");
  auto dec = format::w6::decode_hfdt_v21(as_u8(*raw.value()));
  return dec ? PR<format::w6::HfdtNodeV21>::success(std::move(dec.value()))
             : fail_res<format::w6::HfdtNodeV21>(PE::corrupt_data, EINVAL, "corrupt HFDT");
}
PR<W6BlobBindingV22> Wave6MetadataStateMachine::get_blob_binding(const Digest256& blob_cid) const {
  std::shared_lock lk(mu_);
  auto raw = kv_->get(CfId::cf_version_refs, w6_blob_binding_key(blob_cid));
  if (!raw) return PR<W6BlobBindingV22>::failure(raw.error());
  return raw.value().has_value() ? decode_w6_blob_binding(*raw.value())
                                 : fail_res<W6BlobBindingV22>(PE::not_found, ENOENT, "blob binding not found");
}
PR<std::vector<W6MergeRequestProjectionV22>> Wave6MetadataStateMachine::list_merge_requests(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  std::vector<W6MergeRequestProjectionV22> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, w6_mr_repo_prefix(repo_id), [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto mr = decode_w6_mr_projection(v)) out.push_back(std::move(mr.value()));
    return true;
  });
  return st ? PR<std::vector<W6MergeRequestProjectionV22>>::success(std::move(out))
            : PR<std::vector<W6MergeRequestProjectionV22>>::failure(st.error());
}
PR<std::vector<W6MergeTrainSlotV22>> Wave6MetadataStateMachine::list_merge_train_slots(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  KvBytes pfx{std::byte{kW6TagMergeTrainAndCi}, std::byte{kW6SubMergeTrainSlot}, std::byte{16U}, std::byte{0U}};
  kv_codec::append_raw(pfx, repo_id);
  std::vector<W6MergeTrainSlotV22> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto sl = decode_w6_train_slot(v)) out.push_back(sl.value());
    return true;
  });
  return st ? PR<std::vector<W6MergeTrainSlotV22>>::success(std::move(out))
            : PR<std::vector<W6MergeTrainSlotV22>>::failure(st.error());
}
PR<std::vector<W6CiCheckProjectionV22>> Wave6MetadataStateMachine::list_ci_checks(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  KvBytes pfx{std::byte{kW6TagMergeTrainAndCi}, std::byte{kW6SubCiCheckResult}, std::byte{16U}, std::byte{0U}};
  kv_codec::append_raw(pfx, repo_id);
  std::vector<W6CiCheckProjectionV22> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto c = decode_w6_ci_check(v)) out.push_back(c.value());
    return true;
  });
  return st ? PR<std::vector<W6CiCheckProjectionV22>>::success(std::move(out))
            : PR<std::vector<W6CiCheckProjectionV22>>::failure(st.error());
}
PR<std::vector<Digest256>> Wave6MetadataStateMachine::list_ci_artifact_roots(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  KvBytes pfx{std::byte{kW6TagMergeTrainAndCi}, std::byte{kW6SubCiArtifactRoot}, std::byte{16U}, std::byte{0U}};
  kv_codec::append_raw(pfx, repo_id);
  std::vector<Digest256> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (v.size() == 32U) { Digest256 d{}; for (std::size_t i = 0; i != 32U; ++i) d[i] = std::to_integer<std::uint8_t>(v[i]); out.push_back(d); }
    return true;
  });
  return st ? PR<std::vector<Digest256>>::success(std::move(out)) : PR<std::vector<Digest256>>::failure(st.error());
}
PR<std::vector<W6OutboxRecordV22>> Wave6MetadataStateMachine::list_pending_outbox(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  KvBytes pfx{std::byte{kW6TagWorkspaceAndOutbox}, std::byte{kW6SubWebhookOutbox}, std::byte{16U}, std::byte{0U}};
  kv_codec::append_raw(pfx, repo_id);
  std::vector<W6OutboxRecordV22> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto ob = decode_w6_outbox_record(v); ob && !ob.value().delivered) out.push_back(ob.value());
    return true;
  });
  return st ? PR<std::vector<W6OutboxRecordV22>>::success(std::move(out))
            : PR<std::vector<W6OutboxRecordV22>>::failure(st.error());
}
PR<std::vector<W6WorkspacePinRecordV22>> Wave6MetadataStateMachine::list_active_workspaces(std::optional<Uuid> repo_id) const {
  std::shared_lock lk(mu_);
  KvBytes pfx{std::byte{kW6TagWorkspaceAndOutbox}, std::byte{kW6SubWorkspaceByUuid}};
  if (repo_id.has_value()) { pfx.push_back(std::byte{16U}); pfx.push_back(std::byte{0U}); kv_codec::append_raw(pfx, *repo_id); }
  std::vector<W6WorkspacePinRecordV22> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto ws = decode_w6_workspace_pin(v); ws && ws.value().active) out.push_back(ws.value());
    return true;
  });
  return st ? PR<std::vector<W6WorkspacePinRecordV22>>::success(std::move(out))
            : PR<std::vector<W6WorkspacePinRecordV22>>::failure(st.error());
}
PR<std::vector<std::pair<Digest256, format::w6::ProductRaidGeometryV22>>> Wave6MetadataStateMachine::list_product_geometries() const {
  std::shared_lock lk(mu_);
  const KvBytes pfx{std::byte{kW6TagTopologyAndIdempotency}, std::byte{kW6SubProductGeometryHfpr}};
  std::vector<std::pair<Digest256, format::w6::ProductRaidGeometryV22>> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto g = format::w6::decode_hfpr_v22(as_u8(v))) {
      if (auto gid = format::w6::compute_hfpr_geometry_id(g.value())) out.emplace_back(gid.value(), g.value());
    }
    return true;
  });
  return st ? PR<std::vector<std::pair<Digest256, format::w6::ProductRaidGeometryV22>>>::success(std::move(out))
            : PR<std::vector<std::pair<Digest256, format::w6::ProductRaidGeometryV22>>>::failure(st.error());
}
PR<std::vector<platform::ports::w6::ProductLocatorCommitRootV22>> Wave6MetadataStateMachine::list_product_locator_roots() const {
  std::shared_lock lk(mu_);
  const KvBytes pfx{std::byte{kW6TagTopologyAndIdempotency}, std::byte{kW6SubProductLocatorHfpx}};
  std::vector<platform::ports::w6::ProductLocatorCommitRootV22> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    if (auto l = decode_w6_product_locator_root(v)) out.push_back(l.value());
    return true;
  });
  return st ? PR<std::vector<platform::ports::w6::ProductLocatorCommitRootV22>>::success(std::move(out))
            : PR<std::vector<platform::ports::w6::ProductLocatorCommitRootV22>>::failure(st.error());
}
PR<std::vector<std::pair<Digest256, format::w6::ProductTransitionPlanV22>>> Wave6MetadataStateMachine::list_transition_plans() const {
  std::shared_lock lk(mu_);
  const KvBytes pfx{std::byte{kW6TagTopologyAndIdempotency}, std::byte{kW6SubTransitionPlanHfpt}};
  std::vector<std::pair<Digest256, format::w6::ProductTransitionPlanV22>> out;
  auto st = kv_->scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> v) {
    const auto sp = as_u8(v);
    if (auto p = format::w6::decode_hfpt_v22(sp)) {
      platform::crypto::Blake3Hasher ph; ph.update(format::w6::kHfptV22Domain);
      ph.update(sp.subspan(format::detail::kFramePrefixSize, format::w6::kHfptV22PayloadSize));
      out.emplace_back(ph.finalize(), p.value());
    }
    return true;
  });
  return st ? PR<std::vector<std::pair<Digest256, format::w6::ProductTransitionPlanV22>>>::success(std::move(out))
            : PR<std::vector<std::pair<Digest256, format::w6::ProductTransitionPlanV22>>>::failure(st.error());
}
PR<std::vector<std::pair<std::uint64_t, Digest256>>> Wave6MetadataStateMachine::list_typed_dirty_roots(
    std::uint16_t slot_index_0_to_5, std::uint64_t after_seq, std::uint64_t up_to_seq) const {
  if (slot_index_0_to_5 >= format::kGcReferenceFenceCount) {
    return fail_res<std::vector<std::pair<std::uint64_t, Digest256>>>(PE::invalid_argument, EINVAL, "bad slot");
  }
  std::shared_lock lk(mu_);
  std::vector<std::pair<std::uint64_t, Digest256>> out;
  auto st = kv_->scan_prefix(CfId::cf_open_pins, w6_typed_dirty_root_slot_prefix(slot_index_0_to_5),
                             [&](std::span<const std::byte> k, std::span<const std::byte>) {
    if (k.size() < 45U) return true;
    std::size_t off = 3U; std::uint64_t seq = 0;
    if (!kv_codec::read_be64(k, off, seq)) return true;
    if (seq > up_to_seq) return false;
    if (seq <= after_seq) return true;
    off += 2U; Digest256 d{};
    for (std::size_t i = 0; i != 32U; ++i) d[i] = std::to_integer<std::uint8_t>(k[off++]);
    out.emplace_back(seq, d);
    return true;
  });
  return st ? PR<std::vector<std::pair<std::uint64_t, Digest256>>>::success(std::move(out))
            : PR<std::vector<std::pair<std::uint64_t, Digest256>>>::failure(st.error());
}
PR<W6RepoQuotaUsageV22> Wave6MetadataStateMachine::get_repo_quota_usage(const Uuid& repo_id) const {
  std::shared_lock lk(mu_);
  auto raw = kv_->get(CfId::cf_quota_ledger, w6_repo_quota_key(repo_id));
  if (!raw) return PR<W6RepoQuotaUsageV22>::failure(raw.error());
  return raw.value().has_value() ? decode_repo_quota(*raw.value())
                                 : fail_res<W6RepoQuotaUsageV22>(PE::not_found, ENOENT, "repo quota missing");
}

PS Wave6MetadataStateMachine::stage_hfdt_nodes(
    std::span<const std::pair<Digest256, format::w6::HfdtNodeV21>> nodes) {
  std::unique_lock lk(mu_);
  KvWriteBatch batch;
  for (const auto& [tid, n] : nodes) {
    if (n.subtree_entries > format::w6::kMaxHfdtSubtreeEntries) return fail_st(PE::no_space, EOVERFLOW, "HFDT > 2^42 - 1");
    auto computed = format::w6::compute_hfdt_tree_id_v21(n);
    auto enc = format::w6::encode_hfdt_v21(n);
    if (!computed || computed.value() != tid || !enc) return fail_st(PE::invalid_argument, EINVAL, "invalid staged HFDT");
    batch.put(CfId::cf_version_refs, w6_hfdt_node_key(tid), to_kv(enc.value()));
  }
  return kv_->write_batch(batch, false);
}
PR<Digest256> Wave6MetadataStateMachine::stage_hfcm_commit(const format::w6::CommitRecordV21& commit) {
  std::unique_lock lk(mu_);
  auto cid = format::w6::compute_hfcm_commit_id_v21(commit);
  auto enc = format::w6::encode_hfcm_v21(commit, super_.supported_feature_mask, super_.committed_feature_mask);
  if (!cid || !enc) return fail_res<Digest256>(PE::invalid_argument, EINVAL, "invalid staged HFCM");
  KvWriteBatch batch;
  batch.put(CfId::cf_version_refs, w6_hfcm_commit_key(commit.repository_id, cid.value()), to_kv(enc.value()));
  if (auto st = kv_->write_batch(batch, false); !st) return PR<Digest256>::failure(st.error());
  return PR<Digest256>::success(cid.value());
}
PS Wave6MetadataStateMachine::stage_blob_binding(const W6BlobBindingV22& binding) {
  if (format::detail::all_zero(binding.blob_cid) || binding.object_generation == 0ULL) {
    return fail_st(PE::invalid_argument, EINVAL, "invalid BlobBinding");
  }
  std::unique_lock lk(mu_);
  KvWriteBatch batch; batch.put(CfId::cf_version_refs, w6_blob_binding_key(binding.blob_cid), encode_w6_blob_binding(binding));
  return kv_->write_batch(batch, false);
}

PR<platform::ports::InodeId> Wave6MetadataStateMachine::lookup(platform::ports::InodeId parent, std::string_view name) const {
  return base_sm_->lookup(parent, name);
}
PR<platform::ports::InodeMetadataView> Wave6MetadataStateMachine::getattr(platform::ports::InodeId ino) const {
  return base_sm_->getattr(ino);
}
PS Wave6MetadataStateMachine::record_dirty_root(const platform::ports::DirtyRootEntry& entry) {
  if (auto st = base_sm_->record_dirty_root(entry); !st) return st;
  return (!format::detail::all_zero(entry.root_id) && entry.dirty_since_seq != 0ULL)
             ? record_typed_dirty_root(0U, entry.root_id, entry.dirty_since_seq)
             : PS::success();
}
PR<bool> Wave6MetadataStateMachine::check_tombstone_safe(
    const Digest256& object_id, std::uint64_t data_generation, std::uint64_t frozen_seq) const {
  return base_sm_->check_tombstone_safe(object_id, data_generation, frozen_seq);
}
PS Wave6MetadataStateMachine::register_locator_epoch(std::uint64_t layout_epoch) {
  return base_sm_->register_locator_epoch(layout_epoch);
}
PR<Digest256> Wave6MetadataStateMachine::get_inode_manifest(platform::ports::InodeId ino) const {
  return base_sm_->get_inode_manifest(ino);
}
PR<platform::ports::ManifestBlockLookup> Wave6MetadataStateMachine::read_manifest_block(
    const Digest256& block_id, std::uint64_t expected_gen) const {
  return base_sm_->read_manifest_block(block_id, expected_gen);
}
PR<std::vector<platform::ports::LiveObjectRef>> Wave6MetadataStateMachine::list_live_extents(platform::ports::InodeId ino) const {
  return base_sm_->list_live_extents(ino);
}
PR<bool> Wave6MetadataStateMachine::is_object_referenced(const Digest256& object_id, std::uint64_t data_generation) const {
  return base_sm_->is_object_referenced(object_id, data_generation);
}
PR<std::vector<platform::ports::LiveObjectRef>> Wave6MetadataStateMachine::diff_manifest_roots(
    const Digest256& base_root, const Digest256& target_root) const {
  return base_sm_->diff_manifest_roots(base_root, target_root);
}

}  // namespace harnessfs::namespace_core::w6
