#include <harnessfs/namespace/core/w6/w6_projection_codec.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <limits>

namespace harnessfs::namespace_core::w6 {
namespace {

using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using namespace kv_codec;

inline void append_le16(KvBytes& out, std::uint16_t v) {
  out.push_back(static_cast<std::byte>(v & 0xffU));
  out.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
}
inline void append_be16(KvBytes& out, std::uint16_t v) {
  out.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
  out.push_back(static_cast<std::byte>(v & 0xffU));
}
inline void append_var16_str(KvBytes& out, std::string_view s) {
  const auto n = static_cast<std::uint16_t>(std::min<std::size_t>(s.size(), std::numeric_limits<std::uint16_t>::max()));
  append_le16(out, n);
  append_str(out, s.substr(0, n));
}
inline void append_len16_raw(KvBytes& out, std::span<const std::uint8_t> raw) {
  append_le16(out, static_cast<std::uint16_t>(raw.size()));
  append_raw(out, raw);
}
[[nodiscard]] inline bool read_le16(std::span<const std::byte> in, std::size_t& off, std::uint16_t& out) noexcept {
  if (in.size() - off < 2U) return false;
  out = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(in[off])) |
        (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(in[off + 1])) << 8U);
  off += 2U;
  return true;
}
[[nodiscard]] inline bool read_var16_str(std::span<const std::byte> in, std::size_t& off, std::string& out, std::size_t max_len = 4096U) {
  std::uint16_t len = 0;
  if (!read_le16(in, off, len) || len > max_len || in.size() - off < len) return false;
  out.assign(reinterpret_cast<const char*>(in.data() + off), len);
  off += len;
  return true;
}
[[nodiscard]] inline KvBytes to_kv(const format::Bytes& b) {
  KvBytes out(b.size());
  for (std::size_t i = 0; i != b.size(); ++i) out[i] = static_cast<std::byte>(b[i]);
  return out;
}
[[nodiscard]] inline std::span<const format::Byte> as_u8_span(std::span<const std::byte> s) noexcept {
  return {reinterpret_cast<const format::Byte*>(s.data()), s.size()};
}
[[nodiscard]] inline std::span<const format::Byte> str_u8(std::string_view s) noexcept {
  return {reinterpret_cast<const format::Byte*>(s.data()), s.size()};
}

}  // namespace

KvBytes w6_authority_super_key() {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubAuthoritySuperState); append_var16_str(k, "w6_super"); return k;
}
KvBytes w6_repo_descriptor_key(const platform::ports::Uuid& repo_id) {
  KvBytes k; append_u8(k, kW6TagRepoCatalogAndPolicy); append_u8(k, kW6SubRepoDescriptor); append_len16_raw(k, repo_id); return k;
}
KvBytes w6_scope_policy_key(const platform::ports::Uuid& repo_id, std::string_view scope_path) {
  KvBytes k; append_u8(k, kW6TagRepoCatalogAndPolicy); append_u8(k, kW6SubScopePolicyDigest); append_len16_raw(k, repo_id); append_var16_str(k, scope_path); return k;
}
KvBytes w6_ref_repo_prefix(const platform::ports::Uuid& repo_id) {
  KvBytes k; append_u8(k, kW6TagRepoRefProjection); append_len16_raw(k, repo_id); return k;
}
KvBytes w6_ref_key(const platform::ports::Uuid& repo_id, std::string_view ref_name) {
  KvBytes k = w6_ref_repo_prefix(repo_id); append_var16_str(k, ref_name); return k;
}
std::optional<std::string> decode_w6_ref_name_from_key(std::span<const std::byte> key) {
  std::size_t off = 0; std::uint8_t tag = 0; std::uint16_t rlen = 0;
  if (!read_u8(key, off, tag) || tag != kW6TagRepoRefProjection || !read_le16(key, off, rlen) || rlen != 16U || key.size() - off < 16U) return std::nullopt;
  off += 16U;
  std::string name;
  return (read_var16_str(key, off, name, 1024U) && off == key.size()) ? std::optional<std::string>(std::move(name)) : std::nullopt;
}
KvBytes w6_hfcm_commit_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& commit_id) {
  KvBytes k; append_u8(k, kW6TagCommitAndObjectStore); append_u8(k, kW6SubHfcmCommit); append_len16_raw(k, repo_id); append_len16_raw(k, commit_id); return k;
}
KvBytes w6_hfdt_node_key(const platform::ports::Digest256& tree_id) {
  KvBytes k; append_u8(k, kW6TagCommitAndObjectStore); append_u8(k, kW6SubHfdtNode); append_len16_raw(k, tree_id); return k;
}
KvBytes w6_blob_binding_key(const platform::ports::Digest256& blob_cid) {
  KvBytes k; append_u8(k, kW6TagCommitAndObjectStore); append_u8(k, kW6SubBlobBinding); append_len16_raw(k, blob_cid); return k;
}
KvBytes w6_pending_closure_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& closure_root) {
  KvBytes k; append_u8(k, kW6TagCommitAndObjectStore); append_u8(k, kW6SubPendingPubClosure); append_len16_raw(k, repo_id); append_len16_raw(k, closure_root); return k;
}
KvBytes w6_subtree_witness_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& commit_id) {
  KvBytes k; append_u8(k, kW6TagCommitAndObjectStore); append_u8(k, kW6SubSubtreeRebaseWitness); append_len16_raw(k, repo_id); append_len16_raw(k, commit_id); return k;
}
KvBytes w6_collab_event_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& stream_id, std::uint64_t stream_sequence) {
  KvBytes k; append_u8(k, kW6TagCollabEventStream); append_len16_raw(k, repo_id); append_len16_raw(k, stream_id); append_be64(k, stream_sequence); return k;
}
KvBytes w6_mr_repo_prefix(const platform::ports::Uuid& repo_id) {
  KvBytes k; append_u8(k, kW6TagMergeRequestProjection); append_len16_raw(k, repo_id); return k;
}
KvBytes w6_mr_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& mr_id) {
  KvBytes k = w6_mr_repo_prefix(repo_id); append_len16_raw(k, mr_id); return k;
}
KvBytes w6_approval_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& mr_id, const platform::ports::Digest256& approval_event_id) {
  KvBytes k; append_u8(k, kW6TagReviewAndApproval); append_u8(k, kW6SubApprovalGrant); append_len16_raw(k, repo_id); append_len16_raw(k, mr_id); append_len16_raw(k, approval_event_id); return k;
}
KvBytes w6_train_slot_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& train_id, std::uint64_t train_gen) {
  KvBytes k; append_u8(k, kW6TagMergeTrainAndCi); append_u8(k, kW6SubMergeTrainSlot); append_len16_raw(k, repo_id); append_len16_raw(k, train_id); append_be64(k, train_gen); return k;
}
KvBytes w6_ci_check_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& job_id, std::uint32_t attempt) {
  KvBytes k; append_u8(k, kW6TagMergeTrainAndCi); append_u8(k, kW6SubCiCheckResult); append_len16_raw(k, repo_id); append_len16_raw(k, job_id); append_be32(k, attempt); return k;
}
KvBytes w6_ci_artifact_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& artifact_root) {
  KvBytes k; append_u8(k, kW6TagMergeTrainAndCi); append_u8(k, kW6SubCiArtifactRoot); append_len16_raw(k, repo_id); append_len16_raw(k, artifact_root); return k;
}
KvBytes w6_workspace_uuid_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& workspace_uuid) {
  KvBytes k; append_u8(k, kW6TagWorkspaceAndOutbox); append_u8(k, kW6SubWorkspaceByUuid); append_len16_raw(k, repo_id); append_len16_raw(k, workspace_uuid); return k;
}
KvBytes w6_workspace_slot_key(std::uint32_t overlay_slot_id) {
  KvBytes k; append_u8(k, kW6TagWorkspaceAndOutbox); append_u8(k, kW6SubWorkspaceBySlot); append_le16(k, 4U); append_be32(k, overlay_slot_id); return k;
}
KvBytes w6_outbox_key(const platform::ports::Uuid& repo_id, std::uint64_t outbox_seq, const platform::ports::Digest256& event_id) {
  KvBytes k; append_u8(k, kW6TagWorkspaceAndOutbox); append_u8(k, kW6SubWebhookOutbox); append_len16_raw(k, repo_id); append_be64(k, outbox_seq); append_len16_raw(k, event_id); return k;
}
KvBytes w6_idempotency_client_floor_key(const platform::ports::Digest256& authority_scope, std::uint64_t session_incarnation,
                                        const platform::ports::Digest256& principal_id, const platform::ports::Uuid& client_uuid) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubTxnIdempotencyFloor);
  append_len16_raw(k, authority_scope); append_be64(k, session_incarnation); append_len16_raw(k, principal_id); append_len16_raw(k, client_uuid); return k;
}
KvBytes w6_idempotency_5key(const format::w6::TxnIdempotencyKeyV22& key) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubTxnIdempotency5Key);
  append_len16_raw(k, key.authority_scope); append_be64(k, key.session_incarnation);
  append_len16_raw(k, key.principal_id); append_len16_raw(k, key.client_uuid); append_be64(k, key.request_sequence); return k;
}
KvBytes w6_idempotency_seq_index_key(std::uint64_t committed_raft_index, const format::w6::TxnIdempotencyKeyV22& key) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubTxnIdempotencySeqIdx); append_be64(k, committed_raft_index);
  append_len16_raw(k, key.authority_scope); append_be64(k, key.session_incarnation);
  append_len16_raw(k, key.principal_id); append_len16_raw(k, key.client_uuid); append_be64(k, key.request_sequence); return k;
}
KvBytes w6_product_geometry_key(const platform::ports::Digest256& geometry_id) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubProductGeometryHfpr); append_len16_raw(k, geometry_id); return k;
}
KvBytes w6_product_locator_key(const platform::ports::Digest256& object_or_container_id, std::uint64_t object_generation, std::uint64_t stripe_index) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubProductLocatorHfpx);
  append_len16_raw(k, object_or_container_id); append_be64(k, object_generation); append_be64(k, stripe_index); return k;
}
KvBytes w6_transition_plan_key(const platform::ports::Uuid& plan_uuid) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubTransitionPlanHfpt); append_len16_raw(k, plan_uuid); return k;
}
KvBytes w6_cell_range_owner_key(std::string_view path_prefix) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubCellRangeOwner); append_var16_str(k, path_prefix); return k;
}
KvBytes w6_logical_tombstone_key(const platform::ports::Digest256& object_id, std::uint64_t generation) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubLogicalObjectTombstone); append_len16_raw(k, object_id); append_be64(k, generation); return k;
}
KvBytes w6_physical_layout_retire_key(const platform::ports::CellUuid& cell_uuid, const platform::ports::Digest256& layout_digest, std::uint64_t layout_epoch) {
  KvBytes k; append_u8(k, kW6TagTopologyAndIdempotency); append_u8(k, kW6SubPhysicalLayoutRetire);
  append_len16_raw(k, cell_uuid); append_len16_raw(k, layout_digest); append_be64(k, layout_epoch); return k;
}
KvBytes w6_typed_dirty_root_slot_prefix(std::uint16_t slot_index_0_to_5) {
  KvBytes k; append_u8(k, kW6TagOpenPinTypedDirtyRoot); append_be16(k, slot_index_0_to_5); return k;
}
KvBytes w6_typed_dirty_root_key(std::uint16_t slot_index_0_to_5, std::uint64_t raft_seq, const platform::ports::Digest256& root_digest) {
  KvBytes k = w6_typed_dirty_root_slot_prefix(slot_index_0_to_5); append_be64(k, raft_seq); append_len16_raw(k, root_digest); return k;
}

bool is_valid_w6_bundle_kv_key(std::uint8_t cf_id, std::span<const format::Byte> key) noexcept {
  if (cf_id >= kColumnFamilyCount || key.size() < 4U) return false;
  const auto cf = static_cast<CfId>(cf_id);
  if (cf == CfId::cf_version_refs) {
    const std::uint8_t tag = key[0];
    if (tag < kWave6VersionRefsTagMin || tag > kWave6VersionRefsTagMax) return false;
    if (tag == kW6TagTopologyAndIdempotency &&
        (key[1] == kW6SubTxnIdempotency5Key || key[1] == kW6SubTxnIdempotencyFloor ||
         key[1] == kW6SubTxnIdempotencySeqIdx || key[1] == kW6SubAuthoritySuperState)) {
      return false;
    }
    const bool has_sub = (tag != kW6TagRepoRefProjection && tag != kW6TagCollabEventStream && tag != kW6TagMergeRequestProjection);
    const std::size_t off = has_sub ? 2U : 1U;
    if (key.size() < off + 2U) return false;
    const std::uint16_t flen = static_cast<std::uint16_t>(key[off]) | (static_cast<std::uint16_t>(key[off + 1U]) << 8U);
    return flen > 0U && key.size() >= off + 2U + flen;
  }
  return key[0] >= kWave6VersionRefsTagMin && key[0] <= kWave6VersionRefsTagMax;
}

KvBytes encode_w6_authority_super(const W6AuthoritySuperStateV22& s) {
  format::Writer w(168);
  w.fixed(s.cluster_uuid); w.fixed(s.owner_cell_uuid); w.fixed(s.authority_scope_id); w.u64(s.authority_epoch);
  w.u64(s.supported_feature_mask); w.u64(s.committed_feature_mask); w.u64(s.activation_epoch);
  w.u8(static_cast<format::Byte>(s.activation_state)); w.u8(s.pending_v20_erases_drained ? 1U : 0U);
  w.u64(s.last_applied_index); w.u64(s.last_applied_term); w.u64(s.idempotency_retention_floor_index);
  w.u64(s.active_snapshot_floor_index); w.fixed(s.w6_state_digest);
  return to_kv(std::move(w).take());
}
PR<W6AuthoritySuperStateV22> decode_w6_authority_super(std::span<const std::byte> in) {
  format::detail::Reader r(as_u8_span(in));
  W6AuthoritySuperStateV22 s; format::Byte st = 0, dr = 0;
  if (!r.fixed(s.cluster_uuid) || !r.fixed(s.owner_cell_uuid) || !r.fixed(s.authority_scope_id) || !r.u64(s.authority_epoch) ||
      !r.u64(s.supported_feature_mask) || !r.u64(s.committed_feature_mask) || !r.u64(s.activation_epoch) || !r.u8(st) || !r.u8(dr) ||
      !r.u64(s.last_applied_index) || !r.u64(s.last_applied_term) || !r.u64(s.idempotency_retention_floor_index) ||
      !r.u64(s.active_snapshot_floor_index) || !r.fixed(s.w6_state_digest) || r.remaining() != 0U || st > 3U || dr > 1U) {
    return PR<W6AuthoritySuperStateV22>::failure(PE::corrupt_data, "corrupt w6 super state");
  }
  s.activation_state = static_cast<format::w6::Wave6ActivationState>(st);
  s.pending_v20_erases_drained = (dr == 1U);
  return PR<W6AuthoritySuperStateV22>::success(s);
}

KvBytes encode_w6_repo_record(const W6RepositoryRecordV22& r) {
  format::Writer w(160 + r.default_ref.size());
  w.fixed(r.repository_id); w.fixed(r.authority_scope); w.fixed(r.owner_cell_uuid); w.var16(str_u8(r.default_ref));
  w.fixed(r.policy_root); w.fixed(r.security_root); w.u64(r.quota_limit_bytes); w.u64(r.created_seq);
  return to_kv(std::move(w).take());
}
PR<W6RepositoryRecordV22> decode_w6_repo_record(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in));
  W6RepositoryRecordV22 out; format::Bytes ref_b;
  if (!rd.fixed(out.repository_id) || !rd.fixed(out.authority_scope) || !rd.fixed(out.owner_cell_uuid) || !rd.var16(ref_b, 1024U) ||
      !rd.fixed(out.policy_root) || !rd.fixed(out.security_root) || !rd.u64(out.quota_limit_bytes) || !rd.u64(out.created_seq) || rd.remaining() != 0U) {
    return PR<W6RepositoryRecordV22>::failure(PE::corrupt_data, "corrupt w6 repo record");
  }
  out.default_ref.assign(reinterpret_cast<const char*>(ref_b.data()), ref_b.size());
  return PR<W6RepositoryRecordV22>::success(std::move(out));
}

KvBytes encode_w6_ref_record(const W6RefProjectionRecordV22& r) {
  format::Writer w(114);
  w.u8(r.present ? 1U : 0U); w.fixed(r.commit_id); w.fixed(r.tree_root); w.u64(r.ref_generation);
  w.fixed(r.policy_root); w.u64(r.updated_seq); w.u8(r.protected_no_delete ? 1U : 0U);
  return to_kv(std::move(w).take());
}
PR<W6RefProjectionRecordV22> decode_w6_ref_record(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in));
  W6RefProjectionRecordV22 out; format::Byte pres = 0, prot = 0;
  if (!rd.u8(pres) || !rd.fixed(out.commit_id) || !rd.fixed(out.tree_root) || !rd.u64(out.ref_generation) ||
      !rd.fixed(out.policy_root) || !rd.u64(out.updated_seq) || !rd.u8(prot) || rd.remaining() != 0U || pres > 1U || prot > 1U) {
    return PR<W6RefProjectionRecordV22>::failure(PE::corrupt_data, "corrupt w6 ref record");
  }
  out.present = (pres == 1U); out.protected_no_delete = (prot == 1U);
  return PR<W6RefProjectionRecordV22>::success(out);
}

KvBytes encode_w6_blob_binding(const W6BlobBindingV22& b) {
  format::Writer w(80); w.fixed(b.blob_cid); w.u64(b.logical_bytes); w.fixed(b.hfmb_manifest_root); w.u64(b.object_generation);
  return to_kv(std::move(w).take());
}
PR<W6BlobBindingV22> decode_w6_blob_binding(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6BlobBindingV22 b;
  if (!rd.fixed(b.blob_cid) || !rd.u64(b.logical_bytes) || !rd.fixed(b.hfmb_manifest_root) || !rd.u64(b.object_generation) || rd.remaining() != 0U) {
    return PR<W6BlobBindingV22>::failure(PE::corrupt_data, "corrupt w6 blob binding");
  }
  return PR<W6BlobBindingV22>::success(b);
}

KvBytes encode_w6_subtree_witness(const W6SubtreeRebaseWitnessV22& wit) {
  format::Writer w(200 + wit.scope_path.size());
  w.fixed(wit.commit_id); w.fixed(wit.expected_current_root); w.var16(str_u8(wit.scope_path));
  w.fixed(wit.expected_base_subtree); w.fixed(wit.replacement_subtree); w.fixed(wit.rebased_tree_root); w.fixed(wit.expected_scope_policy_digest);
  return to_kv(std::move(w).take());
}
PR<W6SubtreeRebaseWitnessV22> decode_w6_subtree_witness(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6SubtreeRebaseWitnessV22 wit; format::Bytes sp;
  if (!rd.fixed(wit.commit_id) || !rd.fixed(wit.expected_current_root) || !rd.var16(sp, format::w6::kMaxHfcmScopePathBytes) ||
      !rd.fixed(wit.expected_base_subtree) || !rd.fixed(wit.replacement_subtree) || !rd.fixed(wit.rebased_tree_root) ||
      !rd.fixed(wit.expected_scope_policy_digest) || rd.remaining() != 0U) {
    return PR<W6SubtreeRebaseWitnessV22>::failure(PE::corrupt_data, "corrupt w6 subtree witness");
  }
  wit.scope_path.assign(reinterpret_cast<const char*>(sp.data()), sp.size());
  return PR<W6SubtreeRebaseWitnessV22>::success(std::move(wit));
}

KvBytes encode_w6_workspace_pin(const W6WorkspacePinRecordV22& ws) {
  format::Writer w(117);
  w.fixed(ws.repository_id); w.fixed(ws.workspace_uuid); w.u32(ws.overlay_slot_id); w.u64(ws.slot_generation);
  w.fixed(ws.base_commit_id); w.fixed(ws.base_tree_id); w.u64(ws.pinned_seq); w.u8(ws.active ? 1U : 0U);
  return to_kv(std::move(w).take());
}
PR<W6WorkspacePinRecordV22> decode_w6_workspace_pin(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6WorkspacePinRecordV22 ws; format::Byte act = 0;
  if (!rd.fixed(ws.repository_id) || !rd.fixed(ws.workspace_uuid) || !rd.u32(ws.overlay_slot_id) || !rd.u64(ws.slot_generation) ||
      !rd.fixed(ws.base_commit_id) || !rd.fixed(ws.base_tree_id) || !rd.u64(ws.pinned_seq) || !rd.u8(act) || rd.remaining() != 0U || act > 1U) {
    return PR<W6WorkspacePinRecordV22>::failure(PE::corrupt_data, "corrupt w6 workspace pin");
  }
  ws.active = (act == 1U);
  return PR<W6WorkspacePinRecordV22>::success(ws);
}

platform::ports::Bytes encode_w6_pin_delta_batch(std::span<const W6PinDeltaEntryV22> entries) {
  if (entries.empty()) return {};
  format::Writer w(entries.size() * 160U + 4U);
  w.u32(static_cast<std::uint32_t>(entries.size()));
  for (const auto& e : entries) {
    w.u8(static_cast<format::Byte>(e.op)); w.fixed(e.workspace.repository_id); w.fixed(e.workspace.workspace_uuid);
    w.u32(e.workspace.overlay_slot_id); w.u64(e.workspace.slot_generation); w.fixed(e.workspace.base_commit_id);
    w.fixed(e.workspace.base_tree_id); w.fixed(e.closure_root); w.u32(static_cast<std::uint32_t>(e.closure_objects.size()));
    for (const auto& obj : e.closure_objects) w.fixed(obj);
  }
  return std::move(w).take();
}
PR<std::vector<W6PinDeltaEntryV22>> decode_w6_pin_delta_batch(std::span<const format::Byte> in) {
  if (in.empty()) return PR<std::vector<W6PinDeltaEntryV22>>::success({});
  format::detail::Reader rd(in); std::uint32_t count = 0;
  if (!rd.u32(count) || count == 0U || count > 4096U) return PR<std::vector<W6PinDeltaEntryV22>>::failure(PE::invalid_argument, "bad pin count");
  std::vector<W6PinDeltaEntryV22> out; out.reserve(count);
  for (std::uint32_t i = 0; i != count; ++i) {
    W6PinDeltaEntryV22 e; format::Byte op = 0; std::uint32_t obj_count = 0;
    if (!rd.u8(op) || op < 1U || op > 4U || !rd.fixed(e.workspace.repository_id) || !rd.fixed(e.workspace.workspace_uuid) ||
        !rd.u32(e.workspace.overlay_slot_id) || !rd.u64(e.workspace.slot_generation) || !rd.fixed(e.workspace.base_commit_id) ||
        !rd.fixed(e.workspace.base_tree_id) || !rd.fixed(e.closure_root) || !rd.u32(obj_count) || obj_count > 4096U) {
      return PR<std::vector<W6PinDeltaEntryV22>>::failure(PE::invalid_argument, "malformed pin delta");
    }
    e.op = static_cast<W6PinDeltaOp>(op); e.closure_objects.resize(obj_count);
    for (std::uint32_t j = 0; j != obj_count; ++j) {
      if (!rd.fixed(e.closure_objects[j])) return PR<std::vector<W6PinDeltaEntryV22>>::failure(PE::invalid_argument, "truncated pin delta");
    }
    out.push_back(std::move(e));
  }
  return rd.remaining() == 0U ? PR<std::vector<W6PinDeltaEntryV22>>::success(std::move(out))
                              : PR<std::vector<W6PinDeltaEntryV22>>::failure(PE::invalid_argument, "trailing pin bytes");
}
platform::ports::Digest256 compute_w6_pin_delta_root(std::span<const format::Byte> pin_delta_bytes) noexcept {
  if (pin_delta_bytes.empty()) return {};
  platform::crypto::Blake3Hasher h; h.update(kW6PinDeltaDomain); h.update_le64(pin_delta_bytes.size()); h.update(pin_delta_bytes);
  return h.finalize();
}

platform::ports::Bytes encode_w6_quota_delta_batch(std::span<const W6QuotaDeltaEntryV22> entries) {
  if (entries.empty()) return {};
  format::Writer w(entries.size() * 64U + 4U);
  w.u32(static_cast<std::uint32_t>(entries.size()));
  for (const auto& e : entries) {
    w.fixed(e.repository_id); w.i64(e.repo_dedup_raw_delta_bytes); w.i64(e.artifact_dedup_raw_delta_bytes);
    w.i64(e.logical_delta_bytes); w.u32(static_cast<std::uint32_t>(e.added_unique_objects.size()));
    for (const auto& obj : e.added_unique_objects) w.fixed(obj);
  }
  return std::move(w).take();
}
PR<std::vector<W6QuotaDeltaEntryV22>> decode_w6_quota_delta_batch(std::span<const format::Byte> in) {
  if (in.empty()) return PR<std::vector<W6QuotaDeltaEntryV22>>::success({});
  format::detail::Reader rd(in); std::uint32_t count = 0;
  if (!rd.u32(count) || count == 0U || count > 4096U) return PR<std::vector<W6QuotaDeltaEntryV22>>::failure(PE::invalid_argument, "bad quota count");
  std::vector<W6QuotaDeltaEntryV22> out; out.reserve(count);
  for (std::uint32_t i = 0; i != count; ++i) {
    W6QuotaDeltaEntryV22 e; std::uint32_t obj_count = 0;
    if (!rd.fixed(e.repository_id) || !rd.i64(e.repo_dedup_raw_delta_bytes) || !rd.i64(e.artifact_dedup_raw_delta_bytes) ||
        !rd.i64(e.logical_delta_bytes) || !rd.u32(obj_count) || obj_count > 4096U) {
      return PR<std::vector<W6QuotaDeltaEntryV22>>::failure(PE::invalid_argument, "malformed quota delta");
    }
    e.added_unique_objects.resize(obj_count);
    for (std::uint32_t j = 0; j != obj_count; ++j) {
      if (!rd.fixed(e.added_unique_objects[j])) return PR<std::vector<W6QuotaDeltaEntryV22>>::failure(PE::invalid_argument, "truncated quota delta");
    }
    out.push_back(std::move(e));
  }
  return rd.remaining() == 0U ? PR<std::vector<W6QuotaDeltaEntryV22>>::success(std::move(out))
                              : PR<std::vector<W6QuotaDeltaEntryV22>>::failure(PE::invalid_argument, "trailing quota bytes");
}
platform::ports::Digest256 compute_w6_quota_delta_root(std::span<const format::Byte> quota_delta_bytes) noexcept {
  if (quota_delta_bytes.empty()) return {};
  platform::crypto::Blake3Hasher h; h.update(kW6QuotaDeltaDomain); h.update_le64(quota_delta_bytes.size()); h.update(quota_delta_bytes);
  return h.finalize();
}

KvBytes encode_w6_mr_projection(const W6MergeRequestProjectionV22& mr) {
  format::Writer w(160 + mr.src_ref.size() + mr.dst_ref.size());
  w.fixed(mr.repository_id); w.fixed(mr.mr_id); w.var16(str_u8(mr.src_ref)); w.var16(str_u8(mr.dst_ref));
  w.fixed(mr.head_commit); w.fixed(mr.head_tree); w.fixed(mr.title_digest); w.u64(mr.revision);
  w.u8(mr.open ? 1U : 0U); w.u32(mr.valid_approvals); w.u64(mr.updated_seq);
  return to_kv(std::move(w).take());
}
PR<W6MergeRequestProjectionV22> decode_w6_mr_projection(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6MergeRequestProjectionV22 mr; format::Bytes sb, db; format::Byte op = 0;
  if (!rd.fixed(mr.repository_id) || !rd.fixed(mr.mr_id) || !rd.var16(sb, 1024U) || !rd.var16(db, 1024U) ||
      !rd.fixed(mr.head_commit) || !rd.fixed(mr.head_tree) || !rd.fixed(mr.title_digest) || !rd.u64(mr.revision) ||
      !rd.u8(op) || !rd.u32(mr.valid_approvals) || !rd.u64(mr.updated_seq) || rd.remaining() != 0U || op > 1U) {
    return PR<W6MergeRequestProjectionV22>::failure(PE::corrupt_data, "corrupt w6 mr projection");
  }
  mr.src_ref.assign(reinterpret_cast<const char*>(sb.data()), sb.size());
  mr.dst_ref.assign(reinterpret_cast<const char*>(db.data()), db.size());
  mr.open = (op == 1U);
  return PR<W6MergeRequestProjectionV22>::success(std::move(mr));
}

KvBytes encode_w6_train_slot(const W6MergeTrainSlotV22& s) {
  format::Writer w(132);
  w.fixed(s.repository_id); w.fixed(s.train_id); w.u64(s.train_gen); w.u8(s.state);
  w.fixed(s.mr_id); w.fixed(s.base_commit); w.opt_d32(s.spec_commit); w.u64(s.updated_seq);
  return to_kv(std::move(w).take());
}
PR<W6MergeTrainSlotV22> decode_w6_train_slot(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6MergeTrainSlotV22 s; bool nc = false;
  if (!rd.fixed(s.repository_id) || !rd.fixed(s.train_id) || !rd.u64(s.train_gen) || !rd.u8(s.state) ||
      !rd.fixed(s.mr_id) || !rd.fixed(s.base_commit) || !rd.opt_d32(s.spec_commit, nc) || !rd.u64(s.updated_seq) || nc || rd.remaining() != 0U) {
    return PR<W6MergeTrainSlotV22>::failure(PE::corrupt_data, "corrupt w6 train slot");
  }
  return PR<W6MergeTrainSlotV22>::success(s);
}

KvBytes encode_w6_ci_check(const W6CiCheckProjectionV22& c) {
  format::Writer w(200);
  w.fixed(c.repository_id); w.fixed(c.job_id); w.u32(c.attempt); w.fixed(c.candidate_commit); w.fixed(c.candidate_tree);
  w.fixed(c.pipeline_digest); w.u64(c.train_gen); w.fixed(c.lease_id); w.i16(c.exit_status); w.opt_d32(c.artifact_root); w.u64(c.completed_seq);
  return to_kv(std::move(w).take());
}
PR<W6CiCheckProjectionV22> decode_w6_ci_check(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6CiCheckProjectionV22 c; bool nc = false;
  if (!rd.fixed(c.repository_id) || !rd.fixed(c.job_id) || !rd.u32(c.attempt) || !rd.fixed(c.candidate_commit) ||
      !rd.fixed(c.candidate_tree) || !rd.fixed(c.pipeline_digest) || !rd.u64(c.train_gen) || !rd.fixed(c.lease_id) ||
      !rd.i16(c.exit_status) || !rd.opt_d32(c.artifact_root, nc) || !rd.u64(c.completed_seq) || nc || rd.remaining() != 0U) {
    return PR<W6CiCheckProjectionV22>::failure(PE::corrupt_data, "corrupt w6 ci check");
  }
  return PR<W6CiCheckProjectionV22>::success(c);
}

KvBytes encode_w6_outbox_record(const W6OutboxRecordV22& rec) {
  format::Writer w(89); w.fixed(rec.repository_id); w.u64(rec.outbox_seq); w.fixed(rec.event_id); w.fixed(rec.payload_root); w.u8(rec.delivered ? 1U : 0U);
  return to_kv(std::move(w).take());
}
PR<W6OutboxRecordV22> decode_w6_outbox_record(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6OutboxRecordV22 rec; format::Byte del = 0;
  if (!rd.fixed(rec.repository_id) || !rd.u64(rec.outbox_seq) || !rd.fixed(rec.event_id) || !rd.fixed(rec.payload_root) || !rd.u8(del) || rd.remaining() != 0U || del > 1U) {
    return PR<W6OutboxRecordV22>::failure(PE::corrupt_data, "corrupt w6 outbox record");
  }
  rec.delivered = (del == 1U);
  return PR<W6OutboxRecordV22>::success(rec);
}

KvBytes encode_w6_idempotency_value(const W6StoredIdempotencyValueV22& val) {
  format::Writer w(84 + val.committed_result_bytes.size());
  w.fixed(val.request_digest); w.u64(val.committed_index); w.u64(val.committed_term); w.fixed(val.state_digest); w.var32(val.committed_result_bytes);
  return to_kv(std::move(w).take());
}
PR<W6StoredIdempotencyValueV22> decode_w6_idempotency_value(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6StoredIdempotencyValueV22 val;
  if (!rd.fixed(val.request_digest) || !rd.u64(val.committed_index) || !rd.u64(val.committed_term) ||
      !rd.fixed(val.state_digest) || !rd.var32(val.committed_result_bytes, 65536U) || rd.remaining() != 0U) {
    return PR<W6StoredIdempotencyValueV22>::failure(PE::corrupt_data, "corrupt w6 idempotency value");
  }
  return PR<W6StoredIdempotencyValueV22>::success(std::move(val));
}

KvBytes encode_w6_product_locator_root(const platform::ports::w6::ProductLocatorCommitRootV22& loc) {
  auto hbytes = format::w6::encode_hfpx_v22(loc.layout);
  format::Writer w(460);
  if (hbytes) w.var32(hbytes.value()); else w.u32(0U);
  w.fixed(loc.layout_digest); w.fixed(loc.receipt_merkle_root); w.u32(loc.distinct_receipt_count);
  return to_kv(std::move(w).take());
}
PR<platform::ports::w6::ProductLocatorCommitRootV22> decode_w6_product_locator_root(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); format::Bytes hfpx_raw; platform::ports::w6::ProductLocatorCommitRootV22 out;
  if (!rd.var32(hfpx_raw, 2048U) || !rd.fixed(out.layout_digest) || !rd.fixed(out.receipt_merkle_root) || !rd.u32(out.distinct_receipt_count) || rd.remaining() != 0U) {
    return PR<platform::ports::w6::ProductLocatorCommitRootV22>::failure(PE::corrupt_data, "corrupt w6 product locator root");
  }
  auto lay = format::w6::decode_hfpx_v22(hfpx_raw);
  if (!lay) return PR<platform::ports::w6::ProductLocatorCommitRootV22>::failure(PE::corrupt_data, "corrupt embedded HFPX");
  out.layout = lay.value();
  return PR<platform::ports::w6::ProductLocatorCommitRootV22>::success(out);
}

KvBytes encode_w6_cell_range(const W6CellNamespaceRangeV22& r) {
  format::Writer w(64 + r.path_prefix.size()); w.var16(str_u8(r.path_prefix)); w.fixed(r.owner_cell_uuid); w.fixed(r.authority_scope_id); w.u64(r.directory_epoch);
  return to_kv(std::move(w).take());
}
PR<W6CellNamespaceRangeV22> decode_w6_cell_range(std::span<const std::byte> in) {
  format::detail::Reader rd(as_u8_span(in)); W6CellNamespaceRangeV22 out; format::Bytes pfx;
  if (!rd.var16(pfx, 4096U) || !rd.fixed(out.owner_cell_uuid) || !rd.fixed(out.authority_scope_id) || !rd.u64(out.directory_epoch) || rd.remaining() != 0U) {
    return PR<W6CellNamespaceRangeV22>::failure(PE::corrupt_data, "corrupt w6 cell range");
  }
  out.path_prefix.assign(reinterpret_cast<const char*>(pfx.data()), pfx.size());
  return PR<W6CellNamespaceRangeV22>::success(std::move(out));
}

platform::ports::Bytes encode_certified_txn_commit_result(const platform::ports::w6::CertifiedRootTxnCommitResult& res) {
  const auto n = static_cast<std::uint32_t>(std::min(res.ref_generations.size(), res.commit_ids.size()));
  format::Writer w(52U + n * 40U);
  w.u64(res.committed_index); w.u64(res.term); w.fixed(res.request_digest); w.u32(n);
  for (std::uint32_t i = 0; i != n; ++i) { w.u64(res.ref_generations[i]); w.fixed(res.commit_ids[i]); }
  return std::move(w).take();
}
PR<platform::ports::w6::CertifiedRootTxnCommitResult> decode_certified_txn_commit_result(std::span<const format::Byte> in) {
  format::detail::Reader rd(in); platform::ports::w6::CertifiedRootTxnCommitResult out; std::uint32_t n = 0;
  if (!rd.u64(out.committed_index) || !rd.u64(out.term) || !rd.fixed(out.request_digest) || !rd.u32(n) || n > format::w6::kMaxApplyRefUpdates) {
    return PR<platform::ports::w6::CertifiedRootTxnCommitResult>::failure(PE::corrupt_data, "corrupt commit result");
  }
  out.ref_generations.resize(n); out.commit_ids.resize(n);
  for (std::uint32_t i = 0; i != n; ++i) {
    if (!rd.u64(out.ref_generations[i]) || !rd.fixed(out.commit_ids[i])) {
      return PR<platform::ports::w6::CertifiedRootTxnCommitResult>::failure(PE::corrupt_data, "truncated commit result");
    }
  }
  return rd.remaining() == 0U ? PR<platform::ports::w6::CertifiedRootTxnCommitResult>::success(std::move(out))
                              : PR<platform::ports::w6::CertifiedRootTxnCommitResult>::failure(PE::corrupt_data, "trailing commit result");
}

}  // namespace harnessfs::namespace_core::w6
