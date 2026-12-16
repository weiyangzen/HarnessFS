#include <harnessfs/git/publication/publication_coordinator.hpp>

#include <algorithm>
#include <array>
#include <tuple>
#include <utility>

namespace harnessfs::git::publication {
namespace {

inline constexpr std::string_view kClosureRootDomain =
    format::w6::domain_tag("HFS-PUB-CLOSURE-v2.2");
inline constexpr std::string_view kDurabilityRootDomain =
    format::w6::domain_tag("HFS-PUB-DURABLE-v2.2");
inline constexpr std::string_view kPinDeltaDomain =
    format::w6::domain_tag("HFS-PIN-DELTA-v2.2");
inline constexpr std::string_view kQuotaDeltaDomain =
    format::w6::domain_tag("HFS-QUOTA-DELTA-v2.2");

using platform::ports::PortErrc;

[[nodiscard]] PublicationErrc map_auth_port_errc(PortErrc c) noexcept {
  if (c == PortErrc::unauthenticated) return PublicationErrc::unauthenticated;
  if (c == PortErrc::stale_epoch) return PublicationErrc::stale_authority_epoch;
  return PublicationErrc::permission_denied;
}

[[nodiscard]] PublicationErrc map_raft_port_error(
    const platform::ports::PortError& pe) noexcept {
  if (pe.detail >= 1U &&
      pe.detail <= static_cast<std::uint64_t>(PublicationErrc::raft_propose_failed)) {
    return static_cast<PublicationErrc>(pe.detail);
  }
  switch (pe.code) {
    case PortErrc::stale_epoch: return PublicationErrc::stale_authority_epoch;
    case PortErrc::replay_detected:
      return PublicationErrc::idempotency_payload_mismatch;
    case PortErrc::unauthenticated: return PublicationErrc::unauthenticated;
    case PortErrc::permission_denied: return PublicationErrc::permission_denied;
    case PortErrc::conflict: return PublicationErrc::cas_conflict;
    default: return PublicationErrc::raft_propose_failed;
  }
}

[[nodiscard]] Digest256 hash_domain_bytes(std::string_view domain,
                                          std::span<const Byte> data) {
  platform::crypto::Blake3Hasher h;
  h.update(domain);
  h.update_le64(data.size());
  h.update(data);
  return h.finalize();
}

[[nodiscard]] bool verify_scope_ancestors_are_dirs(
    const tree::HfdtTreeStore& tree_store, const Digest256& root_tree,
    std::span<const Byte> scope_path) {
  if (!tree::is_valid_strict_hfcm_scope_path(scope_path)) return false;
  Digest256 cur_dir = root_tree;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= scope_path.size(); ++i) {
    if (i == scope_path.size() || scope_path[i] == static_cast<Byte>('/')) {
      const auto seg = scope_path.subspan(start, i - start);
      const auto ent = tree_store.lookup_entry(cur_dir, seg);
      if (!ent || !ent.value().has_value()) return false;
      if (ent.value()->entry_kind != format::w6::HfdtEntryKind::dir ||
          ent.value()->executable != 0U) {
        return false;
      }
      cur_dir = ent.value()->target_digest;
      start = i + 1U;
    }
  }
  return true;
}

struct PreparedTxnArtifacts {
  format::w6::CertifiedRootTxnEntryV22 entry{};
  Digest256 request_digest{};
  Bytes encoded_bundle{};
  format::RaftCommandV2 raft_cmd{};
  Bytes framed_raft_cmd{};
  std::vector<std::pair<Digest256, Bytes>> validated_commits{};
  std::optional<tree::SubtreeRebaseOutcome> subtree_rebase{};
};

[[nodiscard]] PubResult<PreparedTxnArtifacts> prepare_deterministic_txn(
    const PublicationRequestV2& req, tree::HfdtTreeStore& tree_store,
    tree::HfcmCommitDag& commit_dag, bool enforce_policy_guard) {
  if (req.ref_updates.size() > format::w6::kMaxApplyRefUpdates ||
      req.extra_kv_deltas.size() > format::w6::kMaxApplyKvDeltas ||
      req.pin_delta_bytes.size() > format::w6::kMaxApplyBundleBytes ||
      req.quota_delta_bytes.size() > format::w6::kMaxApplyBundleBytes) {
    return PubResult<PreparedTxnArtifacts>::failure(
        PublicationErrc::batch_limit_exceeded,
        "pre-staging ApplyBundle count/byte ceiling exceeded");
  }
  if (req.ref_updates.empty() && !req.subtree_auto_rebase.has_value()) {
    return PubResult<PreparedTxnArtifacts>::failure(
        PublicationErrc::invalid_argument, "empty ref_updates");
  }

  // Validate staged blob descriptors and compute deterministic payload digests.
  struct CanonicalBlobDesc {
    Digest256 blob_cid{};
    std::uint64_t generation{0};
    Uuid node_uuid{};
    Uuid device_uuid{};
    std::uint32_t length{0};
    Digest256 payload_blake3{};
  };
  std::vector<CanonicalBlobDesc> blob_descs;
  blob_descs.reserve(req.blobs_to_stage.size());
  for (const auto& b : req.blobs_to_stage) {
    if (format::detail::all_zero(b.blob_cid) || b.object_generation == 0U ||
        b.raw_shard_payload.empty() ||
        b.raw_shard_payload.size() > format::kMaximumLogicalRecord ||
        format::detail::all_zero(b.shard_target.node_uuid) ||
        format::detail::all_zero(b.shard_target.device_uuid)) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::invalid_argument, "invalid StagedBlobObject");
    }
    blob_descs.push_back(
        {b.blob_cid, b.object_generation, b.shard_target.node_uuid,
         b.shard_target.device_uuid,
         static_cast<std::uint32_t>(b.raw_shard_payload.size()),
         platform::crypto::blake3_256(b.raw_shard_payload)});
  }
  std::sort(blob_descs.begin(), blob_descs.end(),
            [](const CanonicalBlobDesc& a, const CanonicalBlobDesc& b) {
              return std::tie(a.blob_cid, a.generation, a.node_uuid,
                              a.device_uuid) <
                     std::tie(b.blob_cid, b.generation, b.node_uuid,
                              b.device_uuid);
            });

  // Validate HFDT node encodings and compute canonical node IDs.
  std::vector<Digest256> hfdt_ids;
  hfdt_ids.reserve(req.hfdt_nodes_to_stage.size());
  for (const auto& n : req.hfdt_nodes_to_stage) {
    const auto nid = format::w6::compute_hfdt_tree_id_v21(n);
    if (!nid) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::format_invalid, "invalid HFDT node", nid.error());
    }
    hfdt_ids.push_back(nid.value());
  }
  std::sort(hfdt_ids.begin(), hfdt_ids.end());

  // Validate HFCM commit encodings.
  PreparedTxnArtifacts out;
  out.validated_commits.reserve(req.commits_to_stage.size());
  std::vector<Digest256> commit_ids;
  commit_ids.reserve(req.commits_to_stage.size() + 1U);
  for (const auto& c : req.commits_to_stage) {
    if (c.repository_id != req.repository_id) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::invalid_argument,
          "staged commit repository_id mismatch");
    }
    const auto cid = format::w6::compute_hfcm_commit_id_v21(c);
    if (!cid) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::format_invalid, "invalid HFCM commit", cid.error());
    }
    auto cbytes = format::w6::encode_hfcm_v21(c);
    if (!cbytes) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::format_invalid, "HFCM encode failed",
          cbytes.error());
    }
    out.validated_commits.emplace_back(cid.value(), std::move(cbytes.value()));
    commit_ids.push_back(cid.value());
  }

  std::vector<format::w6::RefUpdateV2> updates = req.ref_updates;
  std::vector<format::w6::ApplyKvDeltaV22> kv_deltas = req.extra_kv_deltas;

  // Check duplicate keys in caller-supplied extra_kv_deltas before adding 0x41.
  std::sort(kv_deltas.begin(), kv_deltas.end(),
            [](const auto& a, const auto& b) {
              if (a.cf_id != b.cf_id) return a.cf_id < b.cf_id;
              return std::lexicographical_compare(
                  a.key.begin(), a.key.end(), b.key.begin(), b.key.end());
            });
  for (std::size_t i = 1; i < kv_deltas.size(); ++i) {
    if (kv_deltas[i - 1].cf_id == kv_deltas[i].cf_id &&
        kv_deltas[i - 1].key == kv_deltas[i].key) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::format_invalid,
          "duplicate (cf_id, key) in ApplyBundle kv_deltas");
    }
  }

  std::optional<Bytes> witness_commit_key;
  if (req.subtree_auto_rebase.has_value()) {
    const auto& spec = *req.subtree_auto_rebase;
    if (!format::w6::is_valid_git_ref_name(spec.target_ref_name) ||
        spec.expected_ref_gen == 0U ||
        spec.proposed_subtree_commit.repository_id != req.repository_id ||
        spec.proposed_subtree_commit.scope_kind !=
            format::w6::HfcmScopeKind::subtree ||
        !spec.proposed_subtree_commit.base_subtree.has_value() ||
        format::detail::all_zero(spec.current_head_commit_id) ||
        format::detail::all_zero(spec.current_head_tree_root) ||
        format::detail::all_zero(spec.base_scope_policy_digest) ||
        format::detail::all_zero(spec.current_scope_policy_digest)) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::invalid_argument, "invalid SubtreeAutoRebaseSpec");
    }
    if (enforce_policy_guard &&
        spec.base_scope_policy_digest != spec.current_scope_policy_digest) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::protected_path_policy_changed,
          "protected-path policy covering scope_path changed");
    }

    // Ensure content-addressed HFDT nodes needed for subtree replacement exist.
    for (const auto& n : req.hfdt_nodes_to_stage) {
      auto ing = tree_store.ingest_node(n);
      if (!ing) {
        return PubResult<PreparedTxnArtifacts>::failure(
            PublicationErrc::format_invalid, "HFDT ingest failed", ing.error());
      }
    }

    // Guard (2): verify non-symlink directory semantics along scope_path on
    // current_head_tree_root (and base_commit tree if base_commit is known).
    if (!verify_scope_ancestors_are_dirs(
            tree_store, spec.current_head_tree_root,
            spec.proposed_subtree_commit.scope_path)) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::cas_conflict,
          "ancestor along scope_path is missing or not a directory");
    }
    if (!format::detail::all_zero(spec.base_commit_id) &&
        commit_dag.contains(spec.base_commit_id)) {
      const auto base_c = commit_dag.get_commit(spec.base_commit_id);
      if (base_c && !verify_scope_ancestors_are_dirs(
                        tree_store, base_c.value().tree_root,
                        spec.proposed_subtree_commit.scope_path)) {
        return PubResult<PreparedTxnArtifacts>::failure(
            PublicationErrc::cas_conflict,
            "base_commit ancestor along scope_path is not a directory");
      }
    }

    auto reb = commit_dag.rebase_subtree_commit(
        spec.proposed_subtree_commit, spec.current_head_commit_id,
        spec.current_head_tree_root, tree_store, false);
    if (!reb) {
      const auto rc = reb.error().code == tree::HfcmDagErrc::cas_conflict
                          ? PublicationErrc::cas_conflict
                          : PublicationErrc::invalid_argument;
      return PubResult<PreparedTxnArtifacts>::failure(
          rc, "subtree auto-rebase guard rejected", reb.error().format_error);
    }

    SubtreeApplyWitnessV22 witness;
    witness.ref_name = spec.target_ref_name;
    witness.expected_current_commit = spec.current_head_commit_id;
    witness.expected_current_tree_root = spec.current_head_tree_root;
    witness.scope_path = spec.proposed_subtree_commit.scope_path;
    witness.expected_base_subtree = *spec.proposed_subtree_commit.base_subtree;
    witness.new_subtree_root = reb.value().replaced_subtree_root;
    witness.rebased_tree_root = reb.value().rebased_repo_tree_root;
    witness.rebased_commit_id = reb.value().rebased_commit_id;
    witness.scope_policy_digest = spec.current_scope_policy_digest;

    auto enc_w = encode_subtree_witness_value(witness);
    if (!enc_w) {
      return PubResult<PreparedTxnArtifacts>::failure(enc_w.error().code,
                                                      enc_w.error().detail);
    }
    Bytes wkey =
        make_cf_commit_key_0x41(req.repository_id, witness.rebased_commit_id);
    witness_commit_key = wkey;
    kv_deltas.push_back({kCfVersionRefsId, std::move(wkey),
                         format::w6::ApplyKvOp::put,
                         std::move(enc_w.value())});

    // Replace or insert target_ref_name CAS update.
    bool replaced = false;
    for (auto& u : updates) {
      if (u.ref_name == spec.target_ref_name) {
        u.op = format::w6::RefUpdateOp::cas;
        u.expected_old_commit = spec.current_head_commit_id;
        if (u.expected_ref_gen == 0U) u.expected_ref_gen = spec.expected_ref_gen;
        u.new_commit = witness.rebased_commit_id;
        u.expected_policy_root = req.expected_policy_root;
        replaced = true;
        break;
      }
    }
    if (!replaced) {
      format::w6::RefUpdateV2 ru;
      ru.ref_name = spec.target_ref_name;
      ru.op = format::w6::RefUpdateOp::cas;
      ru.expected_old_commit = spec.current_head_commit_id;
      ru.expected_ref_gen = spec.expected_ref_gen;
      ru.new_commit = witness.rebased_commit_id;
      ru.expected_policy_root = req.expected_policy_root;
      updates.push_back(std::move(ru));
    }

    commit_ids.push_back(witness.rebased_commit_id);
    out.subtree_rebase = std::move(reb.value());
  }

  for (const auto& [cid, cbytes] : out.validated_commits) {
    Bytes ckey = make_cf_commit_key_0x41(req.repository_id, cid);
    if (witness_commit_key.has_value() && ckey == *witness_commit_key) continue;
    const bool user_defined = std::any_of(
        req.extra_kv_deltas.begin(), req.extra_kv_deltas.end(),
        [&](const auto& d) {
          return d.cf_id == kCfVersionRefsId && d.key == ckey;
        });
    if (!user_defined) {
      kv_deltas.push_back({kCfVersionRefsId, std::move(ckey),
                           format::w6::ApplyKvOp::put, cbytes});
    }
  }

  if (updates.size() > format::w6::kMaxApplyRefUpdates ||
      kv_deltas.size() > format::w6::kMaxApplyKvDeltas) {
    return PubResult<PreparedTxnArtifacts>::failure(
        PublicationErrc::batch_limit_exceeded,
        "ApplyBundle update or kv_delta limit exceeded");
  }

  // Canonical sort of RefUpdateV2[] and ApplyKvDeltaV22[], rejecting duplicates
  // and ref-hierarchy prefix conflicts.
  std::sort(updates.begin(), updates.end(), [](const auto& a, const auto& b) {
    return std::lexicographical_compare(a.ref_name.begin(), a.ref_name.end(),
                                        b.ref_name.begin(), b.ref_name.end());
  });
  for (std::size_t i = 1; i < updates.size(); ++i) {
    const auto& prev = updates[i - 1].ref_name;
    const auto& cur = updates[i].ref_name;
    if (prev == cur) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::format_invalid, "duplicate ref_name in updates");
    }
    if (cur.size() > prev.size() &&
        std::equal(prev.begin(), prev.end(), cur.begin()) &&
        cur[prev.size()] == static_cast<Byte>('/')) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::ref_prefix_conflict,
          "file/directory prefix conflict in RefUpdateV2 batch");
    }
  }

  std::sort(kv_deltas.begin(), kv_deltas.end(),
            [](const auto& a, const auto& b) {
              if (a.cf_id != b.cf_id) return a.cf_id < b.cf_id;
              return std::lexicographical_compare(
                  a.key.begin(), a.key.end(), b.key.begin(), b.key.end());
            });
  for (std::size_t i = 1; i < kv_deltas.size(); ++i) {
    if (kv_deltas[i - 1].cf_id == kv_deltas[i].cf_id &&
        kv_deltas[i - 1].key == kv_deltas[i].key) {
      return PubResult<PreparedTxnArtifacts>::failure(
          PublicationErrc::format_invalid,
          "duplicate (cf_id, key) in ApplyBundle");
    }
  }

  const auto updates_root = format::w6::compute_ref_updates_root_v21(updates);
  if (!updates_root) {
    const auto code = updates_root.error().code == format::FormatErrc::size_limit
                          ? PublicationErrc::batch_limit_exceeded
                          : PublicationErrc::format_invalid;
    return PubResult<PreparedTxnArtifacts>::failure(
        code, "invalid RefUpdateV2 batch", updates_root.error());
  }

  std::sort(commit_ids.begin(), commit_ids.end());

  // Compute deterministic staged_closure_root and durability_proof_root.
  Digest256 staged_closure_root{};
  {
    platform::crypto::Blake3Hasher h;
    h.update(kClosureRootDomain);
    h.update(req.repository_id);
    h.update_le32(static_cast<std::uint32_t>(blob_descs.size()));
    for (const auto& bd : blob_descs) {
      h.update(bd.blob_cid);
      h.update_le64(bd.generation);
      h.update(bd.payload_blake3);
    }
    h.update_le32(static_cast<std::uint32_t>(hfdt_ids.size()));
    for (const auto& tid : hfdt_ids) h.update(tid);
    h.update_le32(static_cast<std::uint32_t>(commit_ids.size()));
    for (const auto& cid : commit_ids) h.update(cid);
    h.update(updates_root.value());
    staged_closure_root = h.finalize();
  }

  Digest256 durability_proof_root{};
  {
    platform::crypto::Blake3Hasher h;
    h.update(kDurabilityRootDomain);
    h.update(req.authority_scope.cluster_uuid);
    h.update(req.repository_id);
    h.update_le32(static_cast<std::uint32_t>(blob_descs.size()));
    for (const auto& bd : blob_descs) {
      h.update(bd.blob_cid);
      h.update_le64(bd.generation);
      h.update(bd.node_uuid);
      h.update(bd.device_uuid);
      h.update_le32(bd.length);
      h.update(bd.payload_blake3);
    }
    h.update(updates_root.value());
    durability_proof_root = h.finalize();
  }

  out.entry.bundle.bundle_version = 2U;
  out.entry.bundle.bundle_flags =
      static_cast<std::uint8_t>(req.flush_filewrite_leases ? 1U : 0U);
  out.entry.bundle.principal_id = req.principal_id;
  out.entry.bundle.session_incarnation = req.session_incarnation;
  out.entry.bundle.updates = std::move(updates);
  out.entry.bundle.kv_deltas = std::move(kv_deltas);
  out.entry.bundle.pin_delta_bytes = req.pin_delta_bytes;
  out.entry.bundle.quota_delta_bytes = req.quota_delta_bytes;

  auto enc_bundle = format::w6::encode_apply_bundle_v22(out.entry.bundle);
  if (!enc_bundle) {
    const auto code = enc_bundle.error().code == format::FormatErrc::size_limit
                          ? PublicationErrc::batch_limit_exceeded
                          : PublicationErrc::format_invalid;
    return PubResult<PreparedTxnArtifacts>::failure(
        code, "ApplyBundleV22 validation/size check failed",
        enc_bundle.error());
  }
  out.encoded_bundle = std::move(enc_bundle.value());

  out.entry.header.repository_id = req.repository_id;
  out.entry.header.authority_scope = req.authority_scope.authority_scope_id;
  out.entry.header.authority_epoch = req.authority_scope.authority_epoch;
  out.entry.header.client_uuid = req.client_uuid;
  out.entry.header.request_sequence = req.request_sequence;
  out.entry.header.expected_policy_root = req.expected_policy_root;
  out.entry.header.expected_security_root = req.expected_security_root;
  out.entry.header.updates_root = updates_root.value();
  out.entry.header.staged_closure_root = staged_closure_root;
  out.entry.header.durability_proof_root = durability_proof_root;
  out.entry.header.root_pin_delta =
      hash_domain_bytes(kPinDeltaDomain, req.pin_delta_bytes);
  out.entry.header.quota_delta =
      hash_domain_bytes(kQuotaDeltaDomain, req.quota_delta_bytes);
  out.entry.header.update_count =
      static_cast<std::uint32_t>(out.entry.bundle.updates.size());
  out.entry.header.flags = req.txn_flags;

  const auto req_digest =
      format::w6::compute_certified_root_txn_request_digest_v22(
          out.entry.header, out.entry.bundle);
  if (!req_digest) {
    return PubResult<PreparedTxnArtifacts>::failure(
        PublicationErrc::format_invalid,
        "CertifiedRootTxnV2 request_digest failed", req_digest.error());
  }
  out.request_digest = req_digest.value();

  auto cmd_res = PublicationCoordinatorV2::build_raft_0x0100_command(
      req.authority_scope.cluster_uuid, req.client_uuid,
      req.session_incarnation, req.request_sequence, out.entry);
  if (!cmd_res) {
    return PubResult<PreparedTxnArtifacts>::failure(
        cmd_res.error().code, cmd_res.error().detail,
        cmd_res.error().format_error);
  }
  out.raft_cmd = std::move(cmd_res.value());

  auto framed_cmd = format::encode_raft_command_v2(
      out.raft_cmd, format::w6::kFullV22Mask, format::w6::kFullV22Mask);
  if (!framed_cmd) {
    const auto code = framed_cmd.error().code == format::FormatErrc::size_limit
                          ? PublicationErrc::batch_limit_exceeded
                          : PublicationErrc::format_invalid;
    return PubResult<PreparedTxnArtifacts>::failure(
        code, "RaftCommandV2 framing exceeded 1 MiB cap", framed_cmd.error());
  }
  out.framed_raft_cmd = std::move(framed_cmd.value());
  return PubResult<PreparedTxnArtifacts>::success(std::move(out));
}

}  // namespace

PublicationCoordinatorV2::PublicationCoordinatorV2(
    platform::ports::CapabilityAuthPort& auth_port,
    platform::ports::StorageTargetPort& storage_port,
    platform::ports::w6::Wave6MetadataStateMachinePort& state_machine,
    platform::ports::RaftLogPort& raft_port, tree::HfdtTreeStore& tree_store,
    tree::HfcmCommitDag& commit_dag,
    FileWriteLeaseRecallPort* lease_recall_port) noexcept
    : auth_port_(auth_port),
      storage_port_(storage_port),
      state_machine_(state_machine),
      raft_port_(raft_port),
      tree_store_(tree_store),
      commit_dag_(commit_dag),
      lease_recall_port_(lease_recall_port) {}

PubResult<format::RaftCommandV2>
PublicationCoordinatorV2::build_raft_0x0100_command(
    const Uuid& cluster_uuid, const Uuid& client_uuid,
    std::uint64_t session_incarnation, std::uint64_t request_sequence,
    const format::w6::CertifiedRootTxnEntryV22& entry) {
  auto enc_entry = format::w6::encode_certified_root_txn_entry_v22(entry);
  if (!enc_entry) {
    const auto code = enc_entry.error().code == format::FormatErrc::size_limit
                          ? PublicationErrc::batch_limit_exceeded
                          : PublicationErrc::format_invalid;
    return PubResult<format::RaftCommandV2>::failure(
        code, "encode_certified_root_txn_entry_v22 failed", enc_entry.error());
  }
  if (enc_entry.value().size() > format::kMaximumRaftCommandBody) {
    return PubResult<format::RaftCommandV2>::failure(
        PublicationErrc::batch_limit_exceeded,
        "0x0100 command body exceeds 1 MiB Raft cap");
  }
  format::RaftCommandV2 cmd;
  cmd.cluster_uuid = cluster_uuid;
  cmd.client_uuid = client_uuid;
  cmd.session_epoch = session_incarnation;
  cmd.request_sequence = request_sequence;
  cmd.opcode =
      static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::certified_root_txn);
  cmd.required_features = format::w6::kForgeDagMask;
  cmd.body = std::move(enc_entry.value());

  auto check_frame = format::encode_raft_command_v2(
      cmd, format::w6::kFullV22Mask, format::w6::kFullV22Mask);
  if (!check_frame) {
    const auto code = check_frame.error().code == format::FormatErrc::size_limit
                          ? PublicationErrc::batch_limit_exceeded
                          : PublicationErrc::format_invalid;
    return PubResult<format::RaftCommandV2>::failure(
        code, "encode_raft_command_v2 failed", check_frame.error());
  }
  return PubResult<format::RaftCommandV2>::success(std::move(cmd));
}

PubResult<PublicationOutcomeV2> PublicationCoordinatorV2::publish(
    const PublicationRequestV2& req, PublicationFaultStage fault_stage) {
  if (format::detail::all_zero(req.repository_id) ||
      format::detail::all_zero(req.authority_scope.cluster_uuid) ||
      format::detail::all_zero(req.authority_scope.authority_scope_id) ||
      req.authority_scope.authority_epoch == 0U ||
      format::detail::all_zero(req.principal_id) ||
      req.session_incarnation == 0U ||
      format::detail::all_zero(req.client_uuid) ||
      req.request_sequence == 0U ||
      format::detail::all_zero(req.expected_policy_root) ||
      format::detail::all_zero(req.expected_security_root)) {
    return PubResult<PublicationOutcomeV2>::failure(
        PublicationErrc::invalid_argument,
        "missing required identity/scope/root fields in PublicationRequestV2");
  }

  // STEP 1: Authenticate principal & session + early ingress 5-key idempotency
  // lookup BEFORE mutable preconditions, lease recall, or storage staging!
  const auto cap_res = auth_port_.verify_capability(
      req.capability_token, req.now_unix_s, req.authority_scope);
  if (!cap_res || !cap_res.value().verified) {
    const auto perr = cap_res ? platform::ports::make_port_error(
                                    PortErrc::unauthenticated, "unverified")
                              : cap_res.error();
    return PubResult<PublicationOutcomeV2>::failure(
        map_auth_port_errc(perr.code), "capability verification failed", {},
        perr);
  }
  if (const auto fence_st = auth_port_.authorize_fenced_action(
          cap_res.value(), platform::ports::CapabilityOperation::write_metadata,
          req.authority_scope.authority_epoch);
      !fence_st) {
    return PubResult<PublicationOutcomeV2>::failure(
        map_auth_port_errc(fence_st.error().code),
        "fenced capability authorization failed", {}, fence_st.error());
  }

  const format::w6::TxnIdempotencyKeyV22 idem_key{
      req.authority_scope.authority_scope_id, req.session_incarnation,
      req.principal_id, req.client_uuid, req.request_sequence};
  const auto idem_lookup =
      state_machine_.lookup_txn_idempotency_step0(idem_key);
  if (!idem_lookup) {
    return PubResult<PublicationOutcomeV2>::failure(
        PublicationErrc::raft_propose_failed,
        "Step-0 idempotency lookup failed", {}, idem_lookup.error());
  }

  if (idem_lookup.value().exists) {
    auto cand =
        prepare_deterministic_txn(req, tree_store_, commit_dag_, false);
    if (!cand ||
        cand.value().request_digest != idem_lookup.value().stored_request_digest) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::idempotency_payload_mismatch,
          "divergent request_digest on ingress Step-0 5-key idempotency lookup");
    }
    auto cached = decode_committed_txn_result(
        idem_lookup.value().committed_result_bytes);
    if (!cached) {
      return PubResult<PublicationOutcomeV2>::failure(
          cached.error().code, cached.error().detail,
          cached.error().format_error);
    }
    PublicationOutcomeV2 out;
    out.commit_result = std::move(cached.value());
    out.served_from_step0_idempotency = true;
    out.sealed_receipt_count = 0U;
    out.embedded_apply_bundle_bytes = cand.value().encoded_bundle.size();
    out.framed_raft_command_bytes = cand.value().framed_raft_cmd.size();
    out.subtree_rebase = std::move(cand.value().subtree_rebase);
    return PubResult<PublicationOutcomeV2>::success(std::move(out));
  }

  // Pre-staging batch ceiling & canonical encoding check (V21-GRILL-R3-C17/C19):
  // reject oversized batches before any lease recall or shard staging without
  // silent splitting!
  auto prepared =
      prepare_deterministic_txn(req, tree_store_, commit_dag_, true);
  if (!prepared) {
    return PubResult<PublicationOutcomeV2>::failure(
        prepared.error().code, prepared.error().detail,
        prepared.error().format_error, prepared.error().port_error);
  }
  auto& art = prepared.value();

  // STEP 2: Recall FILEWRITE leases when --flush is requested.
  if (req.flush_filewrite_leases) {
    if (lease_recall_port_ == nullptr) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::lease_recall_failed,
          "flush_filewrite_leases requested without FileWriteLeaseRecallPort");
    }
    const std::span<const Byte> scope_span =
        req.subtree_auto_rebase.has_value()
            ? std::span<const Byte>(
                  req.subtree_auto_rebase->proposed_subtree_commit.scope_path)
            : std::span<const Byte>{};
    if (const auto st = lease_recall_port_->recall_repository_write_leases(
            req.repository_id, scope_span);
        !st) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::lease_recall_failed,
          "FILEWRITE lease recall failed", {}, st.error());
    }
  }

  // STEP 3: Stage immutable blobs, HFDT nodes, and HFCM commits & verify
  // StorageTargetPort durability receipts before Raft proposal.
  std::size_t receipt_count = 0U;
  for (const auto& blob : req.blobs_to_stage) {
    platform::ports::StageShardRequest sreq;
    sreq.cluster_uuid = req.authority_scope.cluster_uuid;
    sreq.key = {blob.blob_cid, blob.object_generation, 0ULL, 0U};
    sreq.target = blob.shard_target;
    sreq.layout_epoch = req.authority_scope.authority_epoch;
    sreq.payload = blob.raw_shard_payload;

    sreq.header.cluster_uuid = req.authority_scope.cluster_uuid;
    sreq.header.object_id = blob.blob_cid;
    sreq.header.data_generation = blob.object_generation;
    sreq.header.extent_index = 0ULL;
    sreq.header.layout_epoch = req.authority_scope.authority_epoch;
    sreq.header.k = 1U;
    sreq.header.m = 1U;
    sreq.header.shard_index = 0U;
    sreq.header.codec = format::Codec::rep2;
    sreq.header.logical_length =
        static_cast<std::uint32_t>(blob.raw_shard_payload.size());
    sreq.header.payload_length =
        static_cast<std::uint32_t>(blob.raw_shard_payload.size());
    sreq.header.payload_blake3 =
        platform::crypto::blake3_256(blob.raw_shard_payload);

    if (const auto st = storage_port_.stage_shard(sreq); !st) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::storage_staging_failed, "stage_shard failed", {},
          st.error());
    }
    const auto sealed = storage_port_.seal_shard(sreq);
    if (!sealed) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::storage_staging_failed, "seal_shard failed", {},
          sealed.error());
    }
    const auto& rcpt = sealed.value().receipt_v2;
    if (const auto vr = storage_port_.verify_receipt(rcpt); !vr) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::storage_staging_failed,
          "durable receipt verification failed", {}, vr.error());
    }
    if (rcpt.cluster_uuid != sreq.cluster_uuid ||
        rcpt.object_id != blob.blob_cid ||
        rcpt.data_generation != blob.object_generation ||
        rcpt.payload_length != sreq.header.payload_length ||
        rcpt.payload_blake3 != sreq.header.payload_blake3 ||
        format::detail::all_zero(rcpt.ed25519_sig)) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::storage_staging_failed,
          "sealed DurableReceiptV2 field mismatch");
    }
    ++receipt_count;
  }

  for (const auto& n : req.hfdt_nodes_to_stage) {
    const auto ing = tree_store_.ingest_node(n);
    if (!ing) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::format_invalid, "HFDT node staging failed",
          ing.error());
    }
  }
  for (const auto& c : req.commits_to_stage) {
    const auto ing = commit_dag_.ingest_commit(c, false, nullptr);
    if (!ing) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::closure_incomplete, "HFCM commit staging failed",
          ing.error().format_error);
    }
  }
  if (art.subtree_rebase.has_value()) {
    const auto ing = commit_dag_.ingest_commit(
        art.subtree_rebase->rebased_commit, false, nullptr);
    if (!ing) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::closure_incomplete,
          "rebased HFCM commit staging failed", ing.error().format_error);
    }
  }

  if (fault_stage == PublicationFaultStage::abort_after_step3_staging) {
    return PubResult<PublicationOutcomeV2>::failure(
        PublicationErrc::storage_staging_failed,
        "injected crash after Step 3 staging prior to Raft proposal");
  }

  // STEP 4: Verify full transitive DAG + HFDT directory trie closure for every
  // published target commit before proposing CertifiedRootTxnV2.
  for (const auto& u : art.entry.bundle.updates) {
    if (!u.new_commit.has_value()) continue;
    if (!commit_dag_.contains(*u.new_commit)) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::closure_incomplete,
          "RefUpdateV2 new_commit missing from staged HFCM DAG");
    }
    if (const auto derr =
            commit_dag_.verify_dag_closure(*u.new_commit, &tree_store_);
        derr.code != tree::HfcmDagErrc::none) {
      return PubResult<PublicationOutcomeV2>::failure(
          PublicationErrc::closure_incomplete,
          "incomplete transitive HFCM/HFDT closure for new_commit",
          derr.format_error);
    }
  }

  // STEPS 5-7: Propose single Raft 0x0100 entry (CertifiedRootTxnV2 312 B +
  // embedded ApplyBundle <= 512 KiB).
  if (fault_stage == PublicationFaultStage::abort_before_step7_raft_propose) {
    return PubResult<PublicationOutcomeV2>::failure(
        PublicationErrc::raft_propose_failed,
        "injected fault before Step 7 Raft 0x0100 proposal");
  }

  CertifiedRootTxnCommitResult committed{};
  if (auto* cert_auth =
          dynamic_cast<platform::ports::w6::CertifiedAuthorityPort*>(
              &raft_port_);
      cert_auth != nullptr) {
    auto prop =
        cert_auth->propose_certified_root_txn(req.authority_scope, art.entry);
    if (!prop) {
      return PubResult<PublicationOutcomeV2>::failure(
          map_raft_port_error(prop.error()), prop.error().message, {},
          prop.error());
    }
    committed = std::move(prop.value());
  } else {
    platform::ports::RaftProposeRequest preq;
    preq.scope = req.authority_scope;
    preq.client_uuid = req.client_uuid;
    preq.session_epoch = req.session_incarnation;
    preq.request_sequence = req.request_sequence;
    preq.opcode = art.raft_cmd.opcode;
    preq.required_features = art.raft_cmd.required_features;
    preq.body = art.raft_cmd.body;

    auto prop = raft_port_.propose(preq);
    if (!prop) {
      return PubResult<PublicationOutcomeV2>::failure(
          map_raft_port_error(prop.error()), prop.error().message, {},
          prop.error());
    }
    auto dec = decode_committed_txn_result(prop.value().result_bytes);
    if (!dec) {
      return PubResult<PublicationOutcomeV2>::failure(
          dec.error().code, dec.error().detail, dec.error().format_error);
    }
    committed = std::move(dec.value());
  }

  // STEPS 8-10: Return exact committed (raft_index, ref_generations, commit_ids).
  PublicationOutcomeV2 outcome;
  outcome.commit_result = std::move(committed);
  outcome.served_from_step0_idempotency = false;
  outcome.sealed_receipt_count = receipt_count;
  outcome.embedded_apply_bundle_bytes = art.encoded_bundle.size();
  outcome.framed_raft_command_bytes = art.framed_raft_cmd.size();
  outcome.subtree_rebase = std::move(art.subtree_rebase);
  return PubResult<PublicationOutcomeV2>::success(std::move(outcome));
}

}  // namespace harnessfs::git::publication
