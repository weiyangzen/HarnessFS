#include <harnessfs/git/publication/idempotency_and_refs.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>

#include <algorithm>
#include <array>
#include <utility>

namespace harnessfs::git::publication {
namespace {

inline constexpr std::array<Byte, 4> kTxnResMagic{'H', 'F', 'T', 'R'};
inline constexpr std::array<Byte, 4> kWitnessMagic{'H', 'F', 'S', 'W'};
inline constexpr std::array<Byte, 4> kSnapMagic{'H', 'F', 'P', 'S'};
inline constexpr std::string_view kPubStateDomain =
    format::w6::domain_tag("HFS-GIT-PUBSTATE-v2.2");

using platform::ports::MetadataApplyRequest;
using platform::ports::MetadataApplyResult;
using platform::ports::PortErrc;

[[nodiscard]] PortErrc to_port_errc(PublicationErrc c) noexcept {
  switch (c) {
    case PublicationErrc::none: return PortErrc::none;
    case PublicationErrc::stale_authority_epoch: return PortErrc::stale_epoch;
    case PublicationErrc::unauthenticated: return PortErrc::unauthenticated;
    case PublicationErrc::permission_denied: return PortErrc::permission_denied;
    case PublicationErrc::idempotency_payload_mismatch: return PortErrc::replay_detected;
    case PublicationErrc::cas_conflict:
    case PublicationErrc::ref_prefix_conflict:
    case PublicationErrc::policy_root_mismatch:
    case PublicationErrc::security_root_mismatch:
    case PublicationErrc::protected_path_policy_changed:
    case PublicationErrc::tombstoned_object_referenced:
      return PortErrc::conflict;
    default: return PortErrc::invalid_argument;
  }
}

}  // namespace

PubResult<Bytes> encode_committed_txn_result(
    const CertifiedRootTxnCommitResult& res) {
  if (res.committed_index == 0U || res.term == 0U ||
      format::detail::all_zero(res.request_digest) ||
      res.ref_generations.size() > format::w6::kMaxApplyRefUpdates ||
      res.commit_ids.size() > format::w6::kMaxApplyRefUpdates) {
    return PubResult<Bytes>::failure(PublicationErrc::invalid_argument,
                                     "invalid CertifiedRootTxnCommitResult");
  }
  format::Writer w(64U + res.ref_generations.size() * 8U +
                   res.commit_ids.size() * 32U);
  w.u64(res.committed_index);
  w.u64(res.term);
  w.fixed(res.request_digest);
  w.u16(static_cast<std::uint16_t>(res.ref_generations.size()));
  for (const std::uint64_t g : res.ref_generations) w.u64(g);
  w.u16(static_cast<std::uint16_t>(res.commit_ids.size()));
  for (const auto& cid : res.commit_ids) w.fixed(cid);
  return PubResult<Bytes>::success(format::detail::encode_frame(
      kTxnResMagic, format::w6::kForgeV21Version, w.bytes()));
}

PubResult<CertifiedRootTxnCommitResult> decode_committed_txn_result(
    std::span<const Byte> bytes) {
  auto frame = format::detail::decode_frame(bytes, kTxnResMagic, {2, 1, 1},
                                            32U * 1024U);
  if (!frame) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::format_invalid, "bad HFTR frame", frame.error());
  }
  format::detail::Reader r(frame.value().payload);
  CertifiedRootTxnCommitResult out;
  std::uint16_t gen_cnt = 0;
  std::uint16_t cid_cnt = 0;
  if (!r.u64(out.committed_index) || !r.u64(out.term) ||
      !r.fixed(out.request_digest) || !r.u16(gen_cnt) ||
      gen_cnt > format::w6::kMaxApplyRefUpdates) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::format_invalid, "truncated HFTR header");
  }
  out.ref_generations.resize(gen_cnt);
  for (std::uint16_t i = 0; i != gen_cnt; ++i) {
    if (!r.u64(out.ref_generations[i])) {
      return PubResult<CertifiedRootTxnCommitResult>::failure(
          PublicationErrc::format_invalid, "truncated ref_generations");
    }
  }
  if (!r.u16(cid_cnt) || cid_cnt > format::w6::kMaxApplyRefUpdates) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::format_invalid, "invalid commit_ids count");
  }
  out.commit_ids.resize(cid_cnt);
  for (std::uint16_t i = 0; i != cid_cnt; ++i) {
    if (!r.fixed(out.commit_ids[i])) {
      return PubResult<CertifiedRootTxnCommitResult>::failure(
          PublicationErrc::format_invalid, "truncated commit_ids");
    }
  }
  if (r.remaining() != 0U) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::format_invalid, "trailing bytes in HFTR");
  }
  return PubResult<CertifiedRootTxnCommitResult>::success(std::move(out));
}

Bytes make_cf_ref_key_0x40(const Uuid& repository_id,
                           std::span<const Byte> ref_name) {
  format::Writer w(1U + 16U + ref_name.size());
  w.u8(kRefKeyPrefix0x40);
  w.fixed(repository_id);
  w.raw(ref_name);
  return std::move(w).take();
}

Bytes make_cf_commit_key_0x41(const Uuid& repository_id,
                              const Digest256& commit_id) {
  format::Writer w(1U + 16U + 32U);
  w.u8(kCommitIdxPrefix0x41);
  w.fixed(repository_id);
  w.fixed(commit_id);
  return std::move(w).take();
}

Bytes make_cf_idempotency_key_0x42(
    const format::w6::TxnIdempotencyKeyV22& key) {
  format::Writer w(97U);
  w.u8(kIdempotencyPrefix0x42);
  w.fixed(key.authority_scope);
  w.u64(key.session_incarnation);
  w.fixed(key.principal_id);
  w.fixed(key.client_uuid);
  w.u64(key.request_sequence);
  return std::move(w).take();
}

PubResult<Bytes> encode_subtree_witness_value(
    const SubtreeApplyWitnessV22& witness) {
  if (!format::w6::is_valid_git_ref_name(witness.ref_name) ||
      !tree::is_valid_strict_hfcm_scope_path(witness.scope_path) ||
      format::detail::all_zero(witness.expected_current_commit) ||
      format::detail::all_zero(witness.expected_current_tree_root) ||
      format::detail::all_zero(witness.expected_base_subtree) ||
      format::detail::all_zero(witness.new_subtree_root) ||
      format::detail::all_zero(witness.rebased_tree_root) ||
      format::detail::all_zero(witness.rebased_commit_id) ||
      format::detail::all_zero(witness.scope_policy_digest)) {
    return PubResult<Bytes>::failure(PublicationErrc::invalid_argument,
                                     "invalid SubtreeApplyWitnessV22");
  }
  format::Writer w(240U + witness.ref_name.size() + witness.scope_path.size());
  w.var16(witness.ref_name);
  w.fixed(witness.expected_current_commit);
  w.fixed(witness.expected_current_tree_root);
  w.var16(witness.scope_path);
  w.fixed(witness.expected_base_subtree);
  w.fixed(witness.new_subtree_root);
  w.fixed(witness.rebased_tree_root);
  w.fixed(witness.rebased_commit_id);
  w.fixed(witness.scope_policy_digest);
  return PubResult<Bytes>::success(format::detail::encode_frame(
      kWitnessMagic, format::w6::kForgeV21Version, w.bytes()));
}

PubResult<SubtreeApplyWitnessV22> decode_subtree_witness_value(
    std::span<const Byte> bytes) {
  auto frame = format::detail::decode_frame(bytes, kWitnessMagic, {2, 1, 1},
                                            16U * 1024U);
  if (!frame) {
    return PubResult<SubtreeApplyWitnessV22>::failure(
        PublicationErrc::format_invalid, "bad HFSW witness frame",
        frame.error());
  }
  format::detail::Reader r(frame.value().payload);
  SubtreeApplyWitnessV22 w;
  if (!r.var16(w.ref_name, 1024U) || !r.fixed(w.expected_current_commit) ||
      !r.fixed(w.expected_current_tree_root) ||
      !r.var16(w.scope_path, format::w6::kMaxHfcmScopePathBytes) ||
      !r.fixed(w.expected_base_subtree) || !r.fixed(w.new_subtree_root) ||
      !r.fixed(w.rebased_tree_root) || !r.fixed(w.rebased_commit_id) ||
      !r.fixed(w.scope_policy_digest) || r.remaining() != 0U) {
    return PubResult<SubtreeApplyWitnessV22>::failure(
        PublicationErrc::format_invalid, "malformed SubtreeApplyWitnessV22");
  }
  if (!encode_subtree_witness_value(w)) {
    return PubResult<SubtreeApplyWitnessV22>::failure(
        PublicationErrc::format_invalid, "invalid witness fields");
  }
  return PubResult<SubtreeApplyWitnessV22>::success(std::move(w));
}

bool has_ref_hierarchy_prefix_conflict(
    const std::map<Bytes, LiveRefRecordV21>& live_refs) {
  if (live_refs.size() < 2U) return false;
  auto prev_it = live_refs.begin();
  for (auto it = std::next(prev_it); it != live_refs.end(); ++it) {
    const auto& a = prev_it->first;
    const auto& b = it->first;
    if (b.size() > a.size() && std::equal(a.begin(), a.end(), b.begin()) &&
        b[a.size()] == static_cast<Byte>('/')) {
      return true;
    }
    prev_it = it;
  }
  return false;
}

RepositoryTxnStateMachine::RepositoryTxnStateMachine(
    const AuthorityScope& initial_scope, const Digest256& initial_policy_root,
    const Digest256& initial_security_root)
    : scope_(initial_scope),
      policy_root_(initial_policy_root),
      security_root_(initial_security_root) {}

void RepositoryTxnStateMachine::set_authority_epoch(
    std::uint64_t epoch) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  scope_.authority_epoch = epoch;
}

void RepositoryTxnStateMachine::set_policy_and_security_roots(
    const Digest256& policy_root, const Digest256& security_root) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  policy_root_ = policy_root;
  security_root_ = security_root;
}

void RepositoryTxnStateMachine::set_idempotency_retention_floor(
    std::uint64_t floor_index) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  idempotency_retention_floor_ = floor_index;
  for (auto it = idempotency_.begin(); it != idempotency_.end();) {
    if (it->second.committed_index < idempotency_retention_floor_) {
      cf_kv_[kCfVersionRefsId].erase(it->first);
      it = idempotency_.erase(it);
    } else {
      ++it;
    }
  }
}

void RepositoryTxnStateMachine::mark_object_tombstoned(
    const Digest256& object_id) {
  std::lock_guard<std::mutex> lock(mu_);
  tombstoned_objects_.insert(object_id);
}

void RepositoryTxnStateMachine::bind_commit_tree_for_witness(
    const Digest256& commit_id, const Digest256& tree_root,
    const Digest256& scope_policy_digest) {
  std::lock_guard<std::mutex> lock(mu_);
  commit_witness_meta_[commit_id] = {tree_root, scope_policy_digest};
}

std::optional<LiveRefRecordV21> RepositoryTxnStateMachine::get_ref(
    const Uuid& repository_id, std::span<const Byte> ref_name) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto rit = repo_refs_.find(repository_id);
  if (rit == repo_refs_.end()) return std::nullopt;
  const Bytes key(ref_name.begin(), ref_name.end());
  const auto it = rit->second.find(key);
  return it == rit->second.end() ? std::nullopt : std::make_optional(it->second);
}

std::vector<LiveRefRecordV21> RepositoryTxnStateMachine::list_refs(
    const Uuid& repository_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<LiveRefRecordV21> out;
  const auto rit = repo_refs_.find(repository_id);
  if (rit == repo_refs_.end()) return out;
  out.reserve(rit->second.size());
  for (const auto& [k, v] : rit->second) {
    (void)k;
    out.push_back(v);
  }
  return out;
}

std::optional<Bytes> RepositoryTxnStateMachine::get_projected_kv(
    std::uint8_t cf_id, std::span<const Byte> key) const {
  if (cf_id >= cf_kv_.size()) return std::nullopt;
  std::lock_guard<std::mutex> lock(mu_);
  const Bytes k(key.begin(), key.end());
  const auto it = cf_kv_[cf_id].find(k);
  return it == cf_kv_[cf_id].end() ? std::nullopt
                                   : std::make_optional(it->second);
}

std::size_t RepositoryTxnStateMachine::dirty_root_d3_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return dirty_roots_d3_.size();
}

Digest256 RepositoryTxnStateMachine::compute_state_digest_locked() const {
  platform::crypto::Blake3Hasher h;
  h.update(kPubStateDomain);
  h.update(scope_.cluster_uuid);
  h.update(scope_.cell_uuid);
  h.update(scope_.authority_scope_id);
  h.update_le64(scope_.authority_epoch);
  h.update(policy_root_);
  h.update(security_root_);
  h.update_le64(last_applied_index_);

  h.update_le32(static_cast<std::uint32_t>(repo_refs_.size()));
  for (const auto& [repo_id, rmap] : repo_refs_) {
    h.update(repo_id);
    h.update_le32(static_cast<std::uint32_t>(rmap.size()));
    for (const auto& [rname, rec] : rmap) {
      h.update_le16(static_cast<std::uint16_t>(rname.size()));
      h.update(rname);
      h.update(rec.commit_id);
      h.update_le64(rec.ref_generation);
      h.update(rec.policy_root);
    }
  }
  for (std::uint8_t cf = 0; cf != cf_kv_.size(); ++cf) {
    h.update(std::span<const Byte>(&cf, 1U));
    h.update_le32(static_cast<std::uint32_t>(cf_kv_[cf].size()));
    for (const auto& [k, v] : cf_kv_[cf]) {
      h.update_le16(static_cast<std::uint16_t>(k.size()));
      h.update(k);
      h.update_le32(static_cast<std::uint32_t>(v.size()));
      h.update(v);
    }
  }
  h.update_le32(static_cast<std::uint32_t>(idempotency_.size()));
  for (const auto& [ik, iv] : idempotency_) {
    h.update_le16(static_cast<std::uint16_t>(ik.size()));
    h.update(ik);
    h.update_le64(iv.committed_index);
    h.update(iv.request_digest);
    h.update_le32(static_cast<std::uint32_t>(iv.encoded_result.size()));
    h.update(iv.encoded_result);
  }
  return h.finalize();
}

Digest256 RepositoryTxnStateMachine::compute_state_digest() const {
  std::lock_guard<std::mutex> lock(mu_);
  return compute_state_digest_locked();
}

PubResult<Bytes> RepositoryTxnStateMachine::export_install_snapshot() const {
  std::lock_guard<std::mutex> lock(mu_);
  format::Writer w(1024U);
  w.fixed(scope_.cluster_uuid);
  w.fixed(scope_.cell_uuid);
  w.fixed(scope_.authority_scope_id);
  w.u64(scope_.authority_epoch);
  w.fixed(policy_root_);
  w.fixed(security_root_);
  w.u64(last_applied_index_);
  w.u64(idempotency_retention_floor_);

  w.u32(static_cast<std::uint32_t>(repo_refs_.size()));
  for (const auto& [repo_id, rmap] : repo_refs_) {
    w.fixed(repo_id);
    w.u32(static_cast<std::uint32_t>(rmap.size()));
    for (const auto& [rname, rec] : rmap) {
      (void)rname;
      w.var16(rec.ref_name);
      w.fixed(rec.commit_id);
      w.u64(rec.ref_generation);
      w.fixed(rec.policy_root);
    }
  }

  w.u32(static_cast<std::uint32_t>(max_historical_ref_gen_.size()));
  for (const auto& [repo_id, gmap] : max_historical_ref_gen_) {
    w.fixed(repo_id);
    w.u32(static_cast<std::uint32_t>(gmap.size()));
    for (const auto& [rname, max_gen] : gmap) {
      w.var16(rname);
      w.u64(max_gen);
    }
  }

  for (std::uint8_t cf = 0; cf != cf_kv_.size(); ++cf) {
    w.u32(static_cast<std::uint32_t>(cf_kv_[cf].size()));
    for (const auto& [k, v] : cf_kv_[cf]) {
      w.var16(k);
      w.var32(v);
    }
  }

  w.u32(static_cast<std::uint32_t>(idempotency_.size()));
  for (const auto& [ik, iv] : idempotency_) {
    w.var16(ik);
    w.u64(iv.committed_index);
    w.fixed(iv.request_digest);
    w.var32(iv.encoded_result);
  }

  std::vector<std::pair<Digest256, CommitWitnessMeta>> sorted_meta(
      commit_witness_meta_.begin(), commit_witness_meta_.end());
  std::sort(sorted_meta.begin(), sorted_meta.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
  w.u32(static_cast<std::uint32_t>(sorted_meta.size()));
  for (const auto& [cid, meta] : sorted_meta) {
    w.fixed(cid);
    w.fixed(meta.tree_root);
    w.fixed(meta.scope_policy_digest);
  }

  return PubResult<Bytes>::success(format::detail::encode_frame(
      kSnapMagic, format::w6::kForgeV21Version, w.bytes()));
}

PublicationError RepositoryTxnStateMachine::import_install_snapshot(
    std::span<const Byte> snapshot_bytes) {
  auto frame = format::detail::decode_frame(
      snapshot_bytes, kSnapMagic, {2, 1, 1}, 64U * 1024U * 1024U);
  if (!frame) {
    return {PublicationErrc::format_invalid, frame.error(), {}, "bad HFPS"};
  }
  format::detail::Reader r(frame.value().payload);
  AuthorityScope sc;
  Digest256 pol{};
  Digest256 sec{};
  std::uint64_t applied = 0;
  std::uint64_t floor_idx = 0;
  if (!r.fixed(sc.cluster_uuid) || !r.fixed(sc.cell_uuid) ||
      !r.fixed(sc.authority_scope_id) || !r.u64(sc.authority_epoch) ||
      !r.fixed(pol) || !r.fixed(sec) || !r.u64(applied) || !r.u64(floor_idx)) {
    return {PublicationErrc::format_invalid, {}, {}, "truncated HFPS header"};
  }

  std::map<Uuid, std::map<Bytes, LiveRefRecordV21>> next_refs;
  std::uint32_t repo_cnt = 0;
  if (!r.u32(repo_cnt)) return {PublicationErrc::format_invalid};
  for (std::uint32_t i = 0; i != repo_cnt; ++i) {
    Uuid repo_id{};
    std::uint32_t ref_cnt = 0;
    if (!r.fixed(repo_id) || !r.u32(ref_cnt)) {
      return {PublicationErrc::format_invalid};
    }
    auto& rmap = next_refs[repo_id];
    for (std::uint32_t j = 0; j != ref_cnt; ++j) {
      LiveRefRecordV21 rec;
      if (!r.var16(rec.ref_name, 1024U) || !r.fixed(rec.commit_id) ||
          !r.u64(rec.ref_generation) || !r.fixed(rec.policy_root)) {
        return {PublicationErrc::format_invalid};
      }
      rmap[rec.ref_name] = rec;
    }
  }

  std::map<Uuid, std::map<Bytes, std::uint64_t>> next_hist;
  std::uint32_t hist_repos = 0;
  if (!r.u32(hist_repos)) return {PublicationErrc::format_invalid};
  for (std::uint32_t i = 0; i != hist_repos; ++i) {
    Uuid repo_id{};
    std::uint32_t gcnt = 0;
    if (!r.fixed(repo_id) || !r.u32(gcnt)) {
      return {PublicationErrc::format_invalid};
    }
    auto& gmap = next_hist[repo_id];
    for (std::uint32_t j = 0; j != gcnt; ++j) {
      Bytes rname;
      std::uint64_t mg = 0;
      if (!r.var16(rname, 1024U) || !r.u64(mg)) {
        return {PublicationErrc::format_invalid};
      }
      gmap[std::move(rname)] = mg;
    }
  }

  std::array<std::map<Bytes, Bytes>, 9> next_cf;
  for (std::uint8_t cf = 0; cf != next_cf.size(); ++cf) {
    std::uint32_t kcnt = 0;
    if (!r.u32(kcnt)) return {PublicationErrc::format_invalid};
    for (std::uint32_t j = 0; j != kcnt; ++j) {
      Bytes k;
      Bytes v;
      if (!r.var16(k) || !r.var32(v, format::w6::kMaxApplyBundleBytes)) {
        return {PublicationErrc::format_invalid};
      }
      next_cf[cf].emplace(std::move(k), std::move(v));
    }
  }

  std::map<Bytes, IdemStoredValue> next_idem;
  std::uint32_t icnt = 0;
  if (!r.u32(icnt)) return {PublicationErrc::format_invalid};
  for (std::uint32_t j = 0; j != icnt; ++j) {
    Bytes ik;
    IdemStoredValue iv;
    if (!r.var16(ik, 256U) || !r.u64(iv.committed_index) ||
        !r.fixed(iv.request_digest) || !r.var32(iv.encoded_result, 32768U)) {
      return {PublicationErrc::format_invalid};
    }
    auto dec = decode_committed_txn_result(iv.encoded_result);
    if (!dec) return dec.error();
    iv.result = std::move(dec.value());
    next_idem.emplace(std::move(ik), std::move(iv));
  }

  std::unordered_map<Digest256, CommitWitnessMeta, tree::Digest256Hash>
      next_meta;
  std::uint32_t mcnt = 0;
  if (!r.u32(mcnt)) return {PublicationErrc::format_invalid};
  for (std::uint32_t j = 0; j != mcnt; ++j) {
    Digest256 cid{};
    CommitWitnessMeta meta{};
    if (!r.fixed(cid) || !r.fixed(meta.tree_root) ||
        !r.fixed(meta.scope_policy_digest)) {
      return {PublicationErrc::format_invalid};
    }
    next_meta.emplace(cid, meta);
  }
  if (r.remaining() != 0U) return {PublicationErrc::format_invalid};

  std::lock_guard<std::mutex> lock(mu_);
  scope_ = sc;
  policy_root_ = pol;
  security_root_ = sec;
  last_applied_index_ = applied;
  idempotency_retention_floor_ = floor_idx;
  repo_refs_ = std::move(next_refs);
  max_historical_ref_gen_ = std::move(next_hist);
  cf_kv_ = std::move(next_cf);
  idempotency_ = std::move(next_idem);
  commit_witness_meta_ = std::move(next_meta);
  return {};
}

platform::ports::Result<TxnIdempotencyRecordV22>
RepositoryTxnStateMachine::lookup_txn_idempotency_step0(
    const format::w6::TxnIdempotencyKeyV22& key) const {
  const Bytes bin_key = make_cf_idempotency_key_0x42(key);
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = idempotency_.find(bin_key);
  if (it == idempotency_.end()) {
    return platform::ports::Result<TxnIdempotencyRecordV22>::success(
        {false, {}, {}});
  }
  return platform::ports::Result<TxnIdempotencyRecordV22>::success(
      {true, it->second.request_digest, it->second.encoded_result});
}

PubResult<CertifiedRootTxnCommitResult>
RepositoryTxnStateMachine::apply_entry_locked(
    const AuthorityScope& scope, platform::ports::RaftLogIndex raft_index,
    platform::ports::RaftTerm term,
    const format::w6::CertifiedRootTxnEntryV22& entry) {
  if (raft_index == 0U || term == 0U) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::invalid_argument, "zero raft_index or term");
  }
  const auto req_digest_res =
      format::w6::compute_certified_root_txn_request_digest_v22(entry.header,
                                                                entry.bundle);
  if (!req_digest_res) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::format_invalid, "invalid CertifiedRootTxnEntryV22",
        req_digest_res.error());
  }
  const Digest256 req_digest = req_digest_res.value();

  // STEP 0: Atomic 5-key idempotency check BEFORE mutable preconditions!
  const auto idem_key =
      format::w6::make_txn_idempotency_key_v22(entry.header, entry.bundle);
  const Bytes idem_bin_key = make_cf_idempotency_key_0x42(idem_key);
  if (const auto idem_it = idempotency_.find(idem_bin_key);
      idem_it != idempotency_.end()) {
    if (idem_it->second.request_digest == req_digest) {
      if (raft_index > last_applied_index_) last_applied_index_ = raft_index;
      return PubResult<CertifiedRootTxnCommitResult>::success(
          idem_it->second.result);
    }
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::idempotency_payload_mismatch,
        "divergent request_digest on 5-key idempotency replay");
  }

  // Mutable preconditions (Step 8)
  if (scope.authority_scope_id != scope_.authority_scope_id ||
      entry.header.authority_scope != scope_.authority_scope_id ||
      entry.header.authority_epoch != scope_.authority_epoch ||
      scope.authority_epoch != scope_.authority_epoch) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::stale_authority_epoch, "authority scope/epoch mismatch");
  }
  if (entry.header.expected_policy_root != policy_root_) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::policy_root_mismatch, "expected_policy_root mismatch");
  }
  if (entry.header.expected_security_root != security_root_) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::security_root_mismatch,
        "expected_security_root mismatch");
  }
  if (tombstoned_objects_.find(entry.header.staged_closure_root) !=
      tombstoned_objects_.end()) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::tombstoned_object_referenced,
        "staged_closure_root tombstoned");
  }

  std::map<Bytes, LiveRefRecordV21> working_refs;
  if (const auto rit = repo_refs_.find(entry.header.repository_id);
      rit != repo_refs_.end()) {
    working_refs = rit->second;
  }
  std::map<Bytes, std::uint64_t> working_hist;
  if (const auto hit = max_historical_ref_gen_.find(entry.header.repository_id);
      hit != max_historical_ref_gen_.end()) {
    working_hist = hit->second;
  }

  // Validate any embedded SubtreeApplyWitnessV22 records in kv_deltas
  std::vector<SubtreeApplyWitnessV22> decoded_witnesses;
  for (const auto& kv : entry.bundle.kv_deltas) {
    if (kv.cf_id == kCfVersionRefsId && !kv.key.empty() &&
        kv.key.front() == kCommitIdxPrefix0x41 &&
        kv.op == format::w6::ApplyKvOp::put && kv.value.size() >= 16U &&
        kv.value[0] == 'H' && kv.value[1] == 'F' && kv.value[2] == 'S' &&
        kv.value[3] == 'W') {
      auto w_res = decode_subtree_witness_value(kv.value);
      if (!w_res) return PubResult<CertifiedRootTxnCommitResult>::failure(w_res.error().code);
      const auto& w = w_res.value();
      const auto cur_ref_it = working_refs.find(w.ref_name);
      if (cur_ref_it == working_refs.end() ||
          cur_ref_it->second.commit_id != w.expected_current_commit) {
        return PubResult<CertifiedRootTxnCommitResult>::failure(
            PublicationErrc::cas_conflict, "subtree witness head commit moved");
      }
      if (const auto mit = commit_witness_meta_.find(w.expected_current_commit);
          mit != commit_witness_meta_.end()) {
        if (mit->second.tree_root != w.expected_current_tree_root) {
          return PubResult<CertifiedRootTxnCommitResult>::failure(
              PublicationErrc::cas_conflict, "subtree witness tree_root mismatch");
        }
        if (!format::detail::all_zero(mit->second.scope_policy_digest) &&
            mit->second.scope_policy_digest != w.scope_policy_digest) {
          return PubResult<CertifiedRootTxnCommitResult>::failure(
              PublicationErrc::protected_path_policy_changed,
              "protected-path policy covering scope_path changed");
        }
      }
      decoded_witnesses.push_back(std::move(w_res.value()));
    }
  }

  std::vector<std::uint64_t> committed_gens;
  std::vector<Digest256> committed_commits;
  committed_gens.reserve(entry.bundle.updates.size());
  committed_commits.reserve(entry.bundle.updates.size());

  for (const auto& u : entry.bundle.updates) {
    if (u.expected_policy_root != policy_root_) {
      return PubResult<CertifiedRootTxnCommitResult>::failure(
          PublicationErrc::policy_root_mismatch,
          "per-ref expected_policy_root mismatch");
    }
    if (u.new_commit.has_value() &&
        tombstoned_objects_.find(*u.new_commit) != tombstoned_objects_.end()) {
      return PubResult<CertifiedRootTxnCommitResult>::failure(
          PublicationErrc::tombstoned_object_referenced,
          "new_commit references tombstoned object");
    }

    const auto existing_it = working_refs.find(u.ref_name);
    if (u.op == format::w6::RefUpdateOp::create) {
      if (existing_it != working_refs.end()) {
        return PubResult<CertifiedRootTxnCommitResult>::failure(
            PublicationErrc::cas_conflict, "CREATE on existing ref");
      }
      const std::uint64_t next_gen = working_hist[u.ref_name] + 1ULL;
      working_hist[u.ref_name] = next_gen;
      working_refs[u.ref_name] = {u.ref_name, *u.new_commit, next_gen,
                                  u.expected_policy_root};
      committed_gens.push_back(next_gen);
      committed_commits.push_back(*u.new_commit);
    } else if (u.op == format::w6::RefUpdateOp::cas) {
      if (existing_it == working_refs.end() ||
          existing_it->second.commit_id != *u.expected_old_commit ||
          existing_it->second.ref_generation != u.expected_ref_gen) {
        return PubResult<CertifiedRootTxnCommitResult>::failure(
            PublicationErrc::cas_conflict, "CAS old_commit or ref_gen mismatch");
      }
      const std::uint64_t next_gen = existing_it->second.ref_generation + 1ULL;
      working_hist[u.ref_name] = next_gen;
      existing_it->second.commit_id = *u.new_commit;
      existing_it->second.ref_generation = next_gen;
      existing_it->second.policy_root = u.expected_policy_root;
      committed_gens.push_back(next_gen);
      committed_commits.push_back(*u.new_commit);
    } else {
      if (existing_it == working_refs.end() ||
          existing_it->second.commit_id != *u.expected_old_commit ||
          existing_it->second.ref_generation != u.expected_ref_gen) {
        return PubResult<CertifiedRootTxnCommitResult>::failure(
            PublicationErrc::cas_conflict,
            "DELETE old_commit or ref_gen mismatch");
      }
      const std::uint64_t tomb_gen = existing_it->second.ref_generation + 1ULL;
      working_hist[u.ref_name] = tomb_gen;
      working_refs.erase(existing_it);
      committed_gens.push_back(tomb_gen);
    }
  }

  if (has_ref_hierarchy_prefix_conflict(working_refs)) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::ref_prefix_conflict,
        "file/directory prefix conflict in live ref hierarchy");
  }

  CertifiedRootTxnCommitResult commit_res;
  commit_res.committed_index = raft_index;
  commit_res.term = term;
  commit_res.request_digest = req_digest;
  commit_res.ref_generations = std::move(committed_gens);
  commit_res.commit_ids = std::move(committed_commits);

  auto encoded_res = encode_committed_txn_result(commit_res);
  if (!encoded_res) return PubResult<CertifiedRootTxnCommitResult>::failure(encoded_res.error().code);

  // STEP 9: Single atomic WriteBatch mutation across refs, 0x40..0x42 CFs,
  // dirty-root barrier D_3, and 5-key idempotency ledger!
  const auto prev_refs_it = repo_refs_.find(entry.header.repository_id);
  if (prev_refs_it != repo_refs_.end()) {
    for (const auto& [old_name, old_rec] : prev_refs_it->second) {
      (void)old_rec;
      if (working_refs.find(old_name) == working_refs.end()) {
        cf_kv_[kCfVersionRefsId].erase(
            make_cf_ref_key_0x40(entry.header.repository_id, old_name));
      }
    }
  }
  for (const auto& [rname, rec] : working_refs) {
    format::Writer rw(40U);
    rw.fixed(rec.commit_id);
    rw.u64(rec.ref_generation);
    rw.fixed(rec.policy_root);
    cf_kv_[kCfVersionRefsId][make_cf_ref_key_0x40(entry.header.repository_id,
                                                  rname)] = std::move(rw).take();
  }

  for (const auto& kv : entry.bundle.kv_deltas) {
    if (kv.op == format::w6::ApplyKvOp::put) {
      cf_kv_[kv.cf_id][kv.key] = kv.value;
      if (kv.cf_id == kCfVersionRefsId && kv.key.size() == 49U &&
          kv.key.front() == kCommitIdxPrefix0x41 && kv.value.size() >= 16U &&
          kv.value[0] == 'H' && kv.value[1] == 'F' && kv.value[2] == 'C' &&
          kv.value[3] == 'M') {
        if (auto c_dec = format::w6::decode_hfcm_v21(kv.value); c_dec) {
          Digest256 cid{};
          std::copy_n(kv.key.begin() + 17, 32, cid.begin());
          auto& meta = commit_witness_meta_[cid];
          meta.tree_root = c_dec.value().tree_root;
        }
      }
    } else {
      cf_kv_[kv.cf_id].erase(kv.key);
    }
  }

  for (const auto& w : decoded_witnesses) {
    commit_witness_meta_[w.rebased_commit_id] = {w.rebased_tree_root,
                                                 w.scope_policy_digest};
  }

  repo_refs_[entry.header.repository_id] = std::move(working_refs);
  max_historical_ref_gen_[entry.header.repository_id] = std::move(working_hist);

  for (const auto& cid : commit_res.commit_ids) {
    dirty_roots_d3_.emplace_back(raft_index, cid);
  }
  dirty_roots_d3_.emplace_back(raft_index, entry.header.staged_closure_root);

  cf_kv_[kCfVersionRefsId][idem_bin_key] = encoded_res.value();
  idempotency_[idem_bin_key] = {raft_index, req_digest, commit_res,
                                std::move(encoded_res.value())};
  if (raft_index > last_applied_index_) last_applied_index_ = raft_index;

  return PubResult<CertifiedRootTxnCommitResult>::success(std::move(commit_res));
}

PubResult<CertifiedRootTxnCommitResult>
RepositoryTxnStateMachine::apply_raft_0x0100_command(
    const AuthorityScope& scope, platform::ports::RaftLogIndex raft_index,
    platform::ports::RaftTerm term, const format::RaftCommandV2& cmd) {
  const auto verdict = format::w6::validate_sparse_opcode_v22(
      cmd.opcode, format::w6::kFullV22Mask, format::w6::kFullV22Mask);
  if (verdict.status != format::w6::W6OpcodeStatus::admitted ||
      cmd.opcode !=
          static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::certified_root_txn)) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::format_invalid, "expected opcode 0x0100");
  }
  auto entry = format::w6::decode_certified_root_txn_entry_v22(cmd.body);
  if (!entry) {
    return PubResult<CertifiedRootTxnCommitResult>::failure(
        PublicationErrc::format_invalid, "invalid 0x0100 body", entry.error());
  }
  std::lock_guard<std::mutex> lock(mu_);
  return apply_entry_locked(scope, raft_index, term, entry.value());
}

platform::ports::Result<MetadataApplyResult>
RepositoryTxnStateMachine::apply_certified_root_txn(
    const AuthorityScope& scope, platform::ports::RaftLogIndex raft_index,
    platform::ports::RaftTerm term,
    const format::w6::CertifiedRootTxnEntryV22& entry) {
  std::lock_guard<std::mutex> lock(mu_);
  auto res = apply_entry_locked(scope, raft_index, term, entry);
  if (!res) {
    return platform::ports::Result<MetadataApplyResult>::failure(
        to_port_errc(res.error().code), res.error().detail,
        static_cast<std::uint64_t>(res.error().code));
  }
  auto enc = encode_committed_txn_result(res.value());
  if (!enc) {
    return platform::ports::Result<MetadataApplyResult>::failure(
        PortErrc::internal_error, "failed to encode commit result");
  }
  MetadataApplyResult out;
  out.applied_index = raft_index;
  out.state_digest = compute_state_digest_locked();
  out.response_payload = std::move(enc.value());
  return platform::ports::Result<MetadataApplyResult>::success(std::move(out));
}

platform::ports::Result<MetadataApplyResult>
RepositoryTxnStateMachine::apply_committed(
    const MetadataApplyRequest& request) {
  auto res = apply_raft_0x0100_command(request.scope, request.raft_index,
                                       request.term, request.command);
  if (!res) {
    return platform::ports::Result<MetadataApplyResult>::failure(
        to_port_errc(res.error().code), res.error().detail,
        static_cast<std::uint64_t>(res.error().code));
  }
  auto enc = encode_committed_txn_result(res.value());
  if (!enc) {
    return platform::ports::Result<MetadataApplyResult>::failure(
        PortErrc::internal_error, "encode failed");
  }
  MetadataApplyResult out;
  out.applied_index = request.raft_index;
  out.state_digest = compute_state_digest();
  out.response_payload = std::move(enc.value());
  return platform::ports::Result<MetadataApplyResult>::success(std::move(out));
}

platform::ports::Status RepositoryTxnStateMachine::record_typed_dirty_root(
    std::uint16_t slot_index_0_to_5, const Digest256& root_digest,
    std::uint64_t raft_seq) {
  if (slot_index_0_to_5 > 5U || format::detail::all_zero(root_digest)) {
    return platform::ports::Status::failure(PortErrc::invalid_argument);
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (slot_index_0_to_5 == kGcSlotRepositoryRefsD3) {
    dirty_roots_d3_.emplace_back(raft_seq, root_digest);
  }
  return platform::ports::Status::success();
}

platform::ports::Result<Digest256> RepositoryTxnStateMachine::get_inode_manifest(platform::ports::InodeId) const {
  return platform::ports::Result<Digest256>::failure(PortErrc::not_found);
}
platform::ports::Result<platform::ports::ManifestBlockLookup> RepositoryTxnStateMachine::read_manifest_block(const Digest256&, std::uint64_t) const {
  return platform::ports::Result<platform::ports::ManifestBlockLookup>::failure(PortErrc::not_found);
}
platform::ports::Result<std::vector<platform::ports::LiveObjectRef>> RepositoryTxnStateMachine::list_live_extents(platform::ports::InodeId) const {
  return platform::ports::Result<std::vector<platform::ports::LiveObjectRef>>::failure(PortErrc::not_found);
}
platform::ports::Result<bool> RepositoryTxnStateMachine::is_object_referenced(const Digest256&, std::uint64_t) const {
  return platform::ports::Result<bool>::success(false);
}
platform::ports::Result<std::vector<platform::ports::LiveObjectRef>> RepositoryTxnStateMachine::diff_manifest_roots(const Digest256&, const Digest256&) const {
  return platform::ports::Result<std::vector<platform::ports::LiveObjectRef>>::failure(PortErrc::unsupported_feature);
}
platform::ports::Result<platform::ports::InodeId> RepositoryTxnStateMachine::lookup(platform::ports::InodeId, std::string_view) const {
  return platform::ports::Result<platform::ports::InodeId>::failure(PortErrc::not_found);
}
platform::ports::Result<platform::ports::InodeMetadataView> RepositoryTxnStateMachine::getattr(platform::ports::InodeId) const {
  return platform::ports::Result<platform::ports::InodeMetadataView>::failure(PortErrc::not_found);
}
platform::ports::Status RepositoryTxnStateMachine::record_dirty_root(const platform::ports::DirtyRootEntry&) {
  return platform::ports::Status::success();
}
platform::ports::Result<bool> RepositoryTxnStateMachine::check_tombstone_safe(
    const Digest256& object_id, std::uint64_t, std::uint64_t) const {
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& [seq, root] : dirty_roots_d3_) {
    (void)seq;
    if (root == object_id) return platform::ports::Result<bool>::success(false);
  }
  return platform::ports::Result<bool>::success(true);
}
platform::ports::Status RepositoryTxnStateMachine::register_locator_epoch(std::uint64_t) {
  return platform::ports::Status::success();
}
platform::ports::Status RepositoryTxnStateMachine::register_product_geometry(const AuthorityScope&, const format::w6::ProductRaidGeometryV22&) {
  return platform::ports::Status::failure(PortErrc::unsupported_feature);
}
platform::ports::Status RepositoryTxnStateMachine::register_product_locator_root(const AuthorityScope&, const platform::ports::w6::ProductLocatorCommitRootV22&) {
  return platform::ports::Status::failure(PortErrc::unsupported_feature);
}
platform::ports::Result<Digest256> RepositoryTxnStateMachine::advance_transition_plan_cas(const AuthorityScope&, const std::optional<Digest256>&, const format::w6::ProductTransitionPlanV22&) {
  return platform::ports::Result<Digest256>::failure(PortErrc::unsupported_feature);
}
platform::ports::Result<std::uint64_t> RepositoryTxnStateMachine::resolve_hfdt_occurrence_rank(const Digest256&, std::string_view) const {
  return platform::ports::Result<std::uint64_t>::failure(PortErrc::unsupported_feature);
}

}  // namespace harnessfs::git::publication
