#include <harnessfs/git/train/merge_train_coordinator.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <utility>

namespace harnessfs::git::train {
namespace {

inline constexpr std::array<Byte, 4> kMergeTrainMagic{'H', 'F', 'M', 'T'};
inline constexpr std::string_view kTrainSynthUuidDomain =
    format::w6::domain_tag("HFS-TRAIN-UUID-v2.1");

[[nodiscard]] Uuid derive_deterministic_uuid(const Uuid& train_id,
                                             const Uuid& mr_id,
                                             std::uint64_t train_gen,
                                             std::uint64_t nonce,
                                             Byte kind_tag) {
  platform::crypto::Blake3Hasher h;
  h.update(kTrainSynthUuidDomain);
  h.update(std::span<const Byte>(&kind_tag, 1U));
  h.update(train_id);
  h.update(mr_id);
  h.update_le64(train_gen);
  h.update_le64(nonce);
  const Digest256 d = h.finalize();
  Uuid out{};
  std::copy_n(d.begin(), 16U, out.begin());
  if (format::detail::all_zero(out)) out[0] = 1U;
  return out;
}

[[nodiscard]] bool validate_train_config(
    const MergeTrainConfigV21& cfg) noexcept {
  return is_valid_train_window_w(cfg.window_size_w) &&
         cfg.max_queue_depth > 0U && cfg.max_queue_depth <= 1024U &&
         cfg.attempt_deadline_s > 0U && cfg.max_ci_retries <= 16U &&
         cfg.base_retry_backoff_s > 0U &&
         cfg.max_speculative_rebuilds_per_entry <= 256U;
}

void write_opt_uuid(format::Writer& w, const std::optional<Uuid>& u) {
  if (!u.has_value()) {
    w.u8(0U);
  } else {
    w.u8(1U);
    w.fixed(*u);
  }
}

[[nodiscard]] bool read_opt_uuid(format::detail::Reader& r,
                                 std::optional<Uuid>& out) {
  Byte tag = 0U;
  if (!r.u8(tag) || tag > 1U) return false;
  if (tag == 0U) {
    out.reset();
    return true;
  }
  Uuid u{};
  if (!r.fixed(u) || format::detail::all_zero(u)) return false;
  out = u;
  return true;
}

}  // namespace

Bytes make_cf_merge_train_key_0x46(const Uuid& repository_id,
                                   std::span<const Byte> target_ref_name) {
  format::Writer w(17U + target_ref_name.size());
  w.u8(kMergeTrainPrefix0x46);
  w.fixed(repository_id);
  w.raw(target_ref_name);
  return std::move(w).take();
}

TrainResult<Bytes> encode_merge_train_state_v21(
    const DurableMergeTrainStateV21& state) {
  if (format::detail::all_zero(state.train_id) ||
      format::detail::all_zero(state.repository_id) ||
      !format::w6::is_valid_git_ref_name(state.target_ref_name) ||
      !validate_train_config(state.config) || state.train_generation == 0U ||
      format::detail::all_zero(state.pipeline_definition_digest) ||
      format::detail::all_zero(state.runner_principal_id) ||
      state.queue.size() > state.config.max_queue_depth) {
    return TrainResult<Bytes>::failure(TrainErrc::invalid_argument,
                                       "invalid DurableMergeTrainStateV21");
  }

  format::Writer w(256U + state.queue.size() * 256U);
  w.fixed(state.train_id);
  w.fixed(state.repository_id);
  w.var16(state.target_ref_name);
  w.u32(state.config.window_size_w);
  w.u32(state.config.max_queue_depth);
  w.u64(state.config.attempt_deadline_s);
  w.u32(state.config.max_ci_retries);
  w.u64(state.config.base_retry_backoff_s);
  w.u32(state.config.max_speculative_rebuilds_per_entry);
  w.u64(state.train_generation);
  w.fixed(state.pinned_target_commit_id);
  w.u64(state.pinned_target_ref_gen);
  w.fixed(state.pipeline_definition_digest);
  w.fixed(state.runner_principal_id);

  w.u32(static_cast<std::uint32_t>(state.queue.size()));
  for (const auto& e : state.queue) {
    const auto st_raw = static_cast<std::uint8_t>(e.ci_status);
    if (format::detail::all_zero(e.mr_id) || e.mr_revision == 0U ||
        format::detail::all_zero(e.mr_base_commit_id) ||
        format::detail::all_zero(e.mr_head_commit_id) ||
        format::detail::all_zero(e.mr_candidate_tree_id) || st_raw < 1U ||
        st_raw > 5U) {
      return TrainResult<Bytes>::failure(TrainErrc::invalid_argument,
                                         "invalid MergeTrainEntryV21");
    }
    w.fixed(e.mr_id);
    w.u64(e.mr_revision);
    w.fixed(e.mr_author_principal_id);
    w.fixed(e.mr_base_commit_id);
    w.fixed(e.mr_head_commit_id);
    w.fixed(e.mr_candidate_tree_id);
    w.u16(static_cast<std::uint16_t>(e.approvals.size()));
    for (const auto& ap : e.approvals) {
      auto enc_ap = policy::encode_signed_approval_v21(ap);
      if (!enc_ap) {
        return TrainResult<Bytes>::failure(
            TrainErrc::format_invalid, "failed to encode embedded approval");
      }
      w.var32(enc_ap.value());
    }
    w.opt_d32(e.speculative_parent_commit_id);
    w.opt_d32(e.speculative_commit_id);
    w.opt_d32(e.speculative_tree_id);
    w.u64(e.built_train_generation);
    w.u8(st_raw);
    write_opt_uuid(w, e.active_lease_id);
    w.u64(e.lease_deadline_unix_s);
    w.u32(e.ci_attempts_used);
    w.u64(e.next_dispatch_unix_s);
    w.u32(e.speculative_rebuilds_used);
  }

  if (w.size() + 32U > format::w6::kMaxApplyBundleBytes) {
    return TrainResult<Bytes>::failure(
        TrainErrc::format_invalid,
        "encoded Merge Train state exceeds ApplyBundle cap");
  }
  return TrainResult<Bytes>::success(format::detail::encode_frame(
      kMergeTrainMagic, format::w6::kForgeV21Version, w.bytes()));
}

TrainResult<DurableMergeTrainStateV21> decode_merge_train_state_v21(
    std::span<const Byte> bytes) {
  auto frame = format::detail::decode_frame(
      bytes, kMergeTrainMagic, {2, 1, 1}, format::w6::kMaxApplyBundleBytes);
  if (!frame) {
    return TrainResult<DurableMergeTrainStateV21>::failure(
        TrainErrc::format_invalid, "bad HFMT Merge Train frame");
  }
  format::detail::Reader r(frame.value().payload);
  DurableMergeTrainStateV21 st;
  std::uint32_t qcnt = 0;
  if (!r.fixed(st.train_id) || !r.fixed(st.repository_id) ||
      !r.var16(st.target_ref_name, 1024U) ||
      !r.u32(st.config.window_size_w) || !r.u32(st.config.max_queue_depth) ||
      !r.u64(st.config.attempt_deadline_s) ||
      !r.u32(st.config.max_ci_retries) ||
      !r.u64(st.config.base_retry_backoff_s) ||
      !r.u32(st.config.max_speculative_rebuilds_per_entry) ||
      !r.u64(st.train_generation) || !r.fixed(st.pinned_target_commit_id) ||
      !r.u64(st.pinned_target_ref_gen) ||
      !r.fixed(st.pipeline_definition_digest) ||
      !r.fixed(st.runner_principal_id) || !r.u32(qcnt) ||
      !validate_train_config(st.config) || qcnt > st.config.max_queue_depth) {
    return TrainResult<DurableMergeTrainStateV21>::failure(
        TrainErrc::format_invalid, "malformed HFMT header");
  }
  st.queue.reserve(qcnt);
  for (std::uint32_t i = 0; i < qcnt; ++i) {
    MergeTrainEntryV21 e;
    std::uint16_t ap_cnt = 0;
    bool nc = false;
    Byte ci_raw = 0;
    if (!r.fixed(e.mr_id) || !r.u64(e.mr_revision) ||
        !r.fixed(e.mr_author_principal_id) || !r.fixed(e.mr_base_commit_id) ||
        !r.fixed(e.mr_head_commit_id) || !r.fixed(e.mr_candidate_tree_id) ||
        !r.u16(ap_cnt) || ap_cnt > 256U) {
      return TrainResult<DurableMergeTrainStateV21>::failure(
          TrainErrc::format_invalid, "truncated HFMT queue entry");
    }
    e.approvals.reserve(ap_cnt);
    for (std::uint16_t j = 0; j < ap_cnt; ++j) {
      Bytes ap_bytes;
      if (!r.var32(ap_bytes, 16384U)) {
        return TrainResult<DurableMergeTrainStateV21>::failure(
            TrainErrc::format_invalid, "truncated embedded approval");
      }
      auto ap_dec = policy::decode_signed_approval_v21(ap_bytes);
      if (!ap_dec) {
        return TrainResult<DurableMergeTrainStateV21>::failure(
            TrainErrc::format_invalid, "invalid embedded approval");
      }
      e.approvals.push_back(std::move(ap_dec.value()));
    }
    if (!r.opt_d32(e.speculative_parent_commit_id, nc) ||
        !r.opt_d32(e.speculative_commit_id, nc) ||
        !r.opt_d32(e.speculative_tree_id, nc) ||
        !r.u64(e.built_train_generation) || !r.u8(ci_raw) ||
        !read_opt_uuid(r, e.active_lease_id) ||
        !r.u64(e.lease_deadline_unix_s) || !r.u32(e.ci_attempts_used) ||
        !r.u64(e.next_dispatch_unix_s) ||
        !r.u32(e.speculative_rebuilds_used) || ci_raw < 1U || ci_raw > 5U) {
      return TrainResult<DurableMergeTrainStateV21>::failure(
          TrainErrc::format_invalid, "truncated HFMT entry tail");
    }
    e.ci_status = static_cast<TrainCiStatus>(ci_raw);
    st.queue.push_back(std::move(e));
  }
  if (r.remaining() != 0U || !encode_merge_train_state_v21(st)) {
    return TrainResult<DurableMergeTrainStateV21>::failure(
        TrainErrc::format_invalid, "noncanonical or trailing HFMT bytes");
  }
  return TrainResult<DurableMergeTrainStateV21>::success(std::move(st));
}

MergeTrainCoordinatorV21::MergeTrainCoordinatorV21(
    const AuthorityScope& scope, tree::HfdtTreeStore& tree_store,
    tree::HfcmCommitDag& commit_dag, merge::MergeBlobStorePort& blob_store,
    const policy::ClusterSecurityTrustStore& trust_store,
    const policy::PolicyBlobReader& policy_blob_reader,
    checks::HfgpD4ArtifactPinTracker& d4_pins,
    checks::ScopedCiCheckCoordinator& ci_coordinator,
    publication::RepositoryTxnStateMachine& state_machine,
    publication::PublicationCoordinatorV2& publication_coordinator) noexcept
    : scope_(scope),
      tree_store_(tree_store),
      commit_dag_(commit_dag),
      blob_store_(blob_store),
      trust_store_(trust_store),
      policy_blob_reader_(policy_blob_reader),
      d4_pins_(d4_pins),
      ci_coordinator_(ci_coordinator),
      state_machine_(state_machine),
      publication_coordinator_(publication_coordinator) {}

TrainError MergeTrainCoordinatorV21::register_branch_train(
    const Uuid& train_id, const Uuid& repository_id,
    std::span<const Byte> target_ref_name, const MergeTrainConfigV21& config,
    const policy::ProtectedBranchRuleV21& branch_rule,
    const policy::FrozenGroupMembershipSnapshot& group_snapshot,
    const Digest256& pipeline_definition_digest,
    const Digest256& runner_principal_id) {
  if (!is_valid_train_window_w(config.window_size_w)) {
    return {TrainErrc::invalid_window_size,
            "Merge Train window W must be 1 or in [4..16]"};
  }
  if (format::detail::all_zero(train_id) ||
      format::detail::all_zero(repository_id) ||
      !format::w6::is_valid_git_ref_name(target_ref_name) ||
      !validate_train_config(config) ||
      format::detail::all_zero(pipeline_definition_digest) ||
      format::detail::all_zero(runner_principal_id)) {
    return {TrainErrc::invalid_argument, "invalid Merge Train registration"};
  }

  const auto live_ref = state_machine_.get_ref(repository_id, target_ref_name);
  if (!live_ref.has_value()) {
    return {TrainErrc::target_ref_missing,
            "protected target branch does not exist in state machine"};
  }

  BranchContext ctx;
  ctx.state.train_id = train_id;
  ctx.state.repository_id = repository_id;
  ctx.state.target_ref_name.assign(target_ref_name.begin(),
                                   target_ref_name.end());
  ctx.state.config = config;
  ctx.state.train_generation = 1ULL;
  ctx.state.pinned_target_commit_id = live_ref->commit_id;
  ctx.state.pinned_target_ref_gen = live_ref->ref_generation;
  ctx.state.pipeline_definition_digest = pipeline_definition_digest;
  ctx.state.runner_principal_id = runner_principal_id;
  ctx.branch_rule = branch_rule;
  ctx.group_snapshot = group_snapshot;

  auto enc = encode_merge_train_state_v21(ctx.state);
  if (!enc) return enc.error();

  std::lock_guard<std::mutex> lock(mu_);
  const Bytes key_0x46 =
      make_cf_merge_train_key_0x46(repository_id, target_ref_name);
  cf_kv_0x46_[key_0x46] = std::move(enc.value());
  trains_[std::make_pair(repository_id, ctx.state.target_ref_name)] =
      std::move(ctx);
  ci_coordinator_.set_active_train_generation(repository_id, 1ULL);
  return {};
}

TrainResult<policy::TrustedPolicySnapshotV21>
MergeTrainCoordinatorV21::load_current_trusted_policy(
    const BranchContext& ctx) const {
  const auto target_commit =
      commit_dag_.get_commit(ctx.state.pinned_target_commit_id);
  if (!target_commit) {
    return TrainResult<policy::TrustedPolicySnapshotV21>::failure(
        TrainErrc::target_ref_missing,
        "pinned target commit missing from HFCM DAG");
  }
  auto snap = policy::build_trusted_policy_snapshot_v21(
      ctx.state.target_ref_name, ctx.state.pinned_target_commit_id,
      target_commit.value().tree_root, ctx.branch_rule, ctx.group_snapshot,
      tree_store_, policy_blob_reader_);
  if (!snap) {
    return TrainResult<policy::TrustedPolicySnapshotV21>::failure(
        TrainErrc::policy_rejected, snap.error().detail);
  }
  return TrainResult<policy::TrustedPolicySnapshotV21>::success(
      std::move(snap.value()));
}

void MergeTrainCoordinatorV21::invalidate_from_index_locked(
    BranchContext& ctx, std::size_t start_idx, bool bump_generation) {
  if (bump_generation) {
    ctx.state.train_generation += 1ULL;
    ci_coordinator_.set_active_train_generation(ctx.state.repository_id,
                                                ctx.state.train_generation);
  }
  for (std::size_t j = start_idx; j < ctx.state.queue.size(); ++j) {
    auto& e = ctx.state.queue[j];
    if (e.active_lease_id.has_value()) {
      (void)ci_coordinator_.revoke_or_expire_lease(*e.active_lease_id);
      e.active_lease_id.reset();
    }
    if (e.speculative_commit_id.has_value()) {
      d4_pins_.unpin_collab_or_outbox_root(*e.speculative_commit_id);
    }
    e.speculative_parent_commit_id.reset();
    e.speculative_commit_id.reset();
    e.speculative_tree_id.reset();
    e.built_train_generation = 0ULL;
    e.ci_attempts_used = 0U;
    e.next_dispatch_unix_s = 0ULL;
    e.lease_deadline_unix_s = 0ULL;
    if (e.ci_status != TrainCiStatus::paused_rebuild_budget || j == 0U) {
      e.ci_status = TrainCiStatus::pending_build;
    }
  }
}

TrainError MergeTrainCoordinatorV21::drive_window_and_promote_locked(
    BranchContext& ctx, const TrainPublicationCredentials& creds,
    std::uint64_t now_unix_s, TrainStepReportV21& report) {
  const auto live_ref = state_machine_.get_ref(ctx.state.repository_id,
                                               ctx.state.target_ref_name);
  if (!live_ref.has_value()) {
    return {TrainErrc::target_ref_missing, "protected target branch missing"};
  }
  if (live_ref->commit_id != ctx.state.pinned_target_commit_id ||
      live_ref->ref_generation != ctx.state.pinned_target_ref_gen) {
    ctx.state.pinned_target_commit_id = live_ref->commit_id;
    ctx.state.pinned_target_ref_gen = live_ref->ref_generation;
    invalidate_from_index_locked(ctx, 0U, true);
  }

  bool progress = true;
  while (progress && !ctx.state.queue.empty()) {
    progress = false;

    // 1. Unpause head if it was paused waiting for speculative rebuild budget.
    if (ctx.state.queue.front().ci_status ==
        TrainCiStatus::paused_rebuild_budget) {
      ctx.state.queue.front().ci_status = TrainCiStatus::pending_build;
    }

    // 2. Anti-starvation deadline & stale/expired runner lease scan across
    // active speculative window [0 .. min(W, queue.size())).
    const std::size_t win_end = std::min<std::size_t>(
        ctx.state.config.window_size_w, ctx.state.queue.size());
    bool evicted_on_timeout = false;
    for (std::size_t i = 0U; i < win_end; ++i) {
      auto& entry = ctx.state.queue[i];
      if (entry.ci_status != TrainCiStatus::running_lease ||
          !entry.active_lease_id.has_value()) {
        continue;
      }
      const auto lview = ci_coordinator_.get_lease(*entry.active_lease_id);
      const bool lease_dead =
          !lview.has_value() ||
          lview->state == checks::RunnerLeaseState::expired_or_revoked ||
          now_unix_s > entry.lease_deadline_unix_s;
      if (!lease_dead) continue;

      (void)ci_coordinator_.revoke_or_expire_lease(*entry.active_lease_id);
      entry.active_lease_id.reset();

      if (entry.ci_attempts_used <= ctx.state.config.max_ci_retries) {
        const std::uint32_t shift =
            std::min<std::uint32_t>(entry.ci_attempts_used - 1U, 20U);
        entry.next_dispatch_unix_s =
            now_unix_s + (ctx.state.config.base_retry_backoff_s << shift);
        entry.ci_status = TrainCiStatus::waiting_backoff;
      } else {
        // Hung runner exceeded deadline & bounded retries -> evict entry and
        // cascade-invalidate descendants so queue is never starved (G-14)!
        report.evictions.push_back(
            {entry.mr_id, TrainEvictionReason::hung_runner_deadline_exceeded,
             std::nullopt});
        if (entry.speculative_commit_id.has_value()) {
          d4_pins_.unpin_collab_or_outbox_root(*entry.speculative_commit_id);
        }
        ctx.state.queue.erase(ctx.state.queue.begin() +
                              static_cast<std::ptrdiff_t>(i));
        invalidate_from_index_locked(ctx, i, true);
        evicted_on_timeout = true;
        progress = true;
        break;
      }
    }
    if (evicted_on_timeout || ctx.state.queue.empty()) continue;

    // 3. Head-only atomic promotion check (index 0 ONLY!).
    auto& head = ctx.state.queue.front();
    if (head.ci_status == TrainCiStatus::passed &&
        head.speculative_commit_id.has_value() &&
        head.speculative_tree_id.has_value() &&
        head.built_train_generation == ctx.state.train_generation &&
        head.speculative_parent_commit_id ==
            ctx.state.pinned_target_commit_id &&
        ci_coordinator_.has_passing_check(ctx.state.repository_id,
                                          *head.speculative_commit_id,
                                          ctx.state.train_generation)) {
      // Re-verify live signer revocations + trusted target CODEOWNERS stability!
      const auto base_commit_rec =
          commit_dag_.get_commit(head.mr_base_commit_id);
      const auto cur_target_pol = load_current_trusted_policy(ctx);
      bool policy_ok = false;
      if (base_commit_rec && cur_target_pol) {
        auto base_pol = policy::build_trusted_policy_snapshot_v21(
            ctx.state.target_ref_name, head.mr_base_commit_id,
            base_commit_rec.value().tree_root, ctx.branch_rule,
            ctx.group_snapshot, tree_store_, policy_blob_reader_);
        const bool same_codeowners =
            base_pol.has_value() &&
            (base_pol.value().codeowners.has_value() ==
             cur_target_pol.value().codeowners.has_value()) &&
            (!base_pol.value().codeowners.has_value() ||
             base_pol.value().codeowners->raw_content_digest ==
                 cur_target_pol.value().codeowners->raw_content_digest);
        if (same_codeowners) {
          policy::MergeRequestPolicyInputV21 pin;
          pin.expected_scope = scope_;
          pin.repository_id = ctx.state.repository_id;
          pin.mr_id = head.mr_id;
          pin.current_mr_revision = head.mr_revision;
          pin.mr_author_principal_id = head.mr_author_principal_id;
          pin.base_commit = head.mr_base_commit_id;
          pin.head_commit = head.mr_head_commit_id;
          pin.candidate_tree = head.mr_candidate_tree_id;
          pin.approvals = head.approvals;
          auto dec = policy::evaluate_merge_request_policy_v21(
              base_pol.value(), pin, tree_store_, trust_store_);
          policy_ok = dec.has_value() && dec.value().allowed;
        }
      }

      if (!policy_ok) {
        report.evictions.push_back(
            {head.mr_id, TrainEvictionReason::policy_or_approval_unsatisfied,
             std::nullopt});
        d4_pins_.unpin_collab_or_outbox_root(*head.speculative_commit_id);
        ctx.state.queue.erase(ctx.state.queue.begin());
        invalidate_from_index_locked(ctx, 0U, true);
        progress = true;
        continue;
      }

      // Promote head atomically via CertifiedRootTxnV2 CAS + embedded 0x46!
      const Digest256 promoted_cid = *head.speculative_commit_id;
      const Digest256 promoted_tid = *head.speculative_tree_id;
      const Uuid promoted_mr_id = head.mr_id;

      const auto c_rec = commit_dag_.get_commit(promoted_cid);
      const auto h_nodes = tree_store_.export_reachable_nodes(promoted_tid);
      if (!c_rec || !h_nodes) {
        return {TrainErrc::publication_failed,
                "missing speculative HFCM/HFDT closure for promotion"};
      }

      DurableMergeTrainStateV21 next_state = ctx.state;
      next_state.queue.erase(next_state.queue.begin());
      next_state.pinned_target_commit_id = promoted_cid;
      next_state.pinned_target_ref_gen = ctx.state.pinned_target_ref_gen + 1ULL;
      auto enc_next_0x46 = encode_merge_train_state_v21(next_state);
      if (!enc_next_0x46) return enc_next_0x46.error();

      publication::PublicationRequestV2 pub_req;
      pub_req.repository_id = ctx.state.repository_id;
      pub_req.authority_scope = scope_;
      pub_req.principal_id = creds.principal_id;
      pub_req.session_incarnation = creds.session_incarnation;
      pub_req.client_uuid = creds.client_uuid;
      pub_req.request_sequence = pub_request_seq_++;
      pub_req.capability_token = creds.capability_token;
      pub_req.now_unix_s = now_unix_s;
      pub_req.expected_policy_root = creds.expected_policy_root;
      pub_req.expected_security_root = creds.expected_security_root;
      pub_req.hfdt_nodes_to_stage = h_nodes.value();
      pub_req.commits_to_stage = {c_rec.value()};
      pub_req.ref_updates = {
          {ctx.state.target_ref_name, format::w6::RefUpdateOp::cas,
           ctx.state.pinned_target_commit_id, ctx.state.pinned_target_ref_gen,
           promoted_cid, creds.expected_policy_root}};
      pub_req.extra_kv_deltas = {
          {publication::kCfVersionRefsId,
           make_cf_merge_train_key_0x46(ctx.state.repository_id,
                                        ctx.state.target_ref_name),
           format::w6::ApplyKvOp::put, enc_next_0x46.value()}};

      auto pub_out = publication_coordinator_.publish(pub_req);
      if (!pub_out) {
        // Concurrent CAS conflict on target branch: reconcile and rebuild!
        if (pub_out.error().code == publication::PublicationErrc::cas_conflict) {
          const auto refreshed = state_machine_.get_ref(
              ctx.state.repository_id, ctx.state.target_ref_name);
          if (refreshed.has_value()) {
            ctx.state.pinned_target_commit_id = refreshed->commit_id;
            ctx.state.pinned_target_ref_gen = refreshed->ref_generation;
            invalidate_from_index_locked(ctx, 0U, true);
            progress = true;
            continue;
          }
        }
        return {TrainErrc::publication_failed, pub_out.error().detail};
      }

      d4_pins_.unpin_collab_or_outbox_root(promoted_cid);
      ctx.state = std::move(next_state);
      report.promotions.push_back(
          {promoted_mr_id, promoted_cid,
           pub_out.value().commit_result.ref_generations.front(),
           pub_out.value().commit_result.committed_index});
      progress = true;
      continue;
    }

    // 4. Build speculative commits C_i = Merge(C_{i-1}, R_i) and dispatch
    // single-use external-runner CI leases across window [0 .. min(W, N)).
    const std::size_t build_end = std::min<std::size_t>(
        ctx.state.config.window_size_w, ctx.state.queue.size());
    bool evicted_on_conflict = false;
    for (std::size_t i = 0U; i < build_end; ++i) {
      Digest256 pred_commit{};
      if (i == 0U) {
        pred_commit = ctx.state.pinned_target_commit_id;
      } else {
        if (!ctx.state.queue[i - 1U].speculative_commit_id.has_value()) {
          break;
        }
        pred_commit = *ctx.state.queue[i - 1U].speculative_commit_id;
      }

      auto& entry = ctx.state.queue[i];
      const bool needs_build =
          !entry.speculative_commit_id.has_value() ||
          entry.speculative_parent_commit_id != pred_commit ||
          entry.built_train_generation != ctx.state.train_generation;

      if (needs_build) {
        if (i > 0U &&
            entry.speculative_rebuilds_used >=
                ctx.state.config.max_speculative_rebuilds_per_entry) {
          entry.ci_status = TrainCiStatus::paused_rebuild_budget;
          break;
        }

        merge::TreeMergeOptionsV21 mopts;
        mopts.repository_id = ctx.state.repository_id;
        auto mres = merge::merge_hfcm_commits_3way_v21(
            tree_store_, commit_dag_, blob_store_, pred_commit,
            entry.mr_head_commit_id, mopts);
        if (!mres) {
          return {TrainErrc::format_invalid, mres.error().detail};
        }
        if (!mres.value().clean) {
          std::optional<merge::ConflictMergeRequestRecordV21> cmr_opt;
          if (mres.value().conflict.has_value()) {
            const std::string cref =
                "refs/heads/conflict/train-" +
                std::to_string(ctx.state.train_generation) + "-" +
                std::to_string(ctx.next_synthetic_id_);
            const Uuid cmr_id = derive_deterministic_uuid(
                ctx.state.train_id, entry.mr_id, ctx.state.train_generation,
                ctx.next_synthetic_id_++, 0xC0U);
            auto cmr = merge::build_conflict_mr_record_v21(
                cmr_id,
                std::span<const Byte>(
                    reinterpret_cast<const Byte*>(cref.data()), cref.size()),
                ctx.state.target_ref_name, entry.mr_head_commit_id,
                *mres.value().conflict);
            if (cmr) cmr_opt = std::move(cmr.value());
          }
          report.evictions.push_back(
              {entry.mr_id, TrainEvictionReason::merge_conflict,
               std::move(cmr_opt)});
          ctx.state.queue.erase(ctx.state.queue.begin() +
                                static_cast<std::ptrdiff_t>(i));
          invalidate_from_index_locked(ctx, i, true);
          evicted_on_conflict = true;
          progress = true;
          break;
        }

        const auto head_rec = commit_dag_.get_commit(entry.mr_head_commit_id);
        if (!head_rec) {
          return {TrainErrc::invalid_argument, "MR head commit missing"};
        }
        format::w6::CommitRecordV21 spec_c = head_rec.value();
        spec_c.tree_root = mres.value().merged_tree_id;
        if (pred_commit == entry.mr_head_commit_id) {
          spec_c.parents = {pred_commit};
        } else {
          spec_c.parents = {pred_commit, entry.mr_head_commit_id};
        }
        spec_c.authored_s = static_cast<std::int64_t>(now_unix_s);
        spec_c.committed_s = static_cast<std::int64_t>(now_unix_s);
        spec_c.immutable_flags = 1U;

        auto ing_c = commit_dag_.ingest_commit(spec_c, true, &tree_store_);
        if (!ing_c) {
          return {TrainErrc::format_invalid,
                  "failed to ingest speculative train commit"};
        }

        (void)d4_pins_.pin_collab_or_outbox_root(ing_c.value(),
                                                 ctx.state.train_generation);
        entry.speculative_parent_commit_id = pred_commit;
        entry.speculative_commit_id = ing_c.value();
        entry.speculative_tree_id = mres.value().merged_tree_id;
        entry.built_train_generation = ctx.state.train_generation;
        entry.ci_status = TrainCiStatus::pending_build;
        entry.ci_attempts_used = 0U;
        entry.next_dispatch_unix_s = 0ULL;
        if (i > 0U) entry.speculative_rebuilds_used += 1U;
      }

      if ((entry.ci_status == TrainCiStatus::pending_build ||
           entry.ci_status == TrainCiStatus::waiting_backoff) &&
          now_unix_s >= entry.next_dispatch_unix_s) {
        const std::uint32_t next_attempt = entry.ci_attempts_used + 1U;
        const std::uint64_t nonce = ctx.next_synthetic_id_++;
        checks::RunnerLeaseV21 lease;
        lease.lease_id = derive_deterministic_uuid(
            ctx.state.train_id, entry.mr_id, ctx.state.train_generation, nonce,
            0x10U);
        lease.cluster_uuid = scope_.cluster_uuid;
        lease.repository_id = ctx.state.repository_id;
        lease.authority_scope = scope_.authority_scope_id;
        lease.authority_epoch = scope_.authority_epoch;
        lease.job_id = derive_deterministic_uuid(
            ctx.state.train_id, entry.mr_id, ctx.state.train_generation, nonce,
            0x20U);
        lease.attempt = next_attempt;
        lease.candidate_commit = *entry.speculative_commit_id;
        lease.candidate_tree = *entry.speculative_tree_id;
        lease.pipeline_definition_digest = ctx.state.pipeline_definition_digest;
        lease.policy_root = creds.expected_policy_root;
        lease.train_generation = ctx.state.train_generation;
        lease.runner_principal_id = ctx.state.runner_principal_id;
        lease.issued_unix_s = now_unix_s;
        lease.expires_unix_s =
            now_unix_s + ctx.state.config.attempt_deadline_s;

        if (const auto lerr = ci_coordinator_.issue_runner_lease(lease);
            lerr.code != checks::ChecksErrc::none) {
          return {TrainErrc::ci_receipt_rejected, lerr.detail};
        }
        entry.active_lease_id = lease.lease_id;
        entry.lease_deadline_unix_s = lease.expires_unix_s;
        entry.ci_attempts_used = next_attempt;
        entry.ci_status = TrainCiStatus::running_lease;
        report.issued_leases.push_back(std::move(lease));
      }
    }
    if (evicted_on_conflict) continue;
  }

  auto enc_0x46 = encode_merge_train_state_v21(ctx.state);
  if (!enc_0x46) return enc_0x46.error();
  Bytes key_0x46 = make_cf_merge_train_key_0x46(ctx.state.repository_id,
                                                ctx.state.target_ref_name);
  cf_kv_0x46_[key_0x46] = enc_0x46.value();
  report.train_generation = ctx.state.train_generation;
  report.active_queue_depth = ctx.state.queue.size();
  report.kv_delta_0x46 = {publication::kCfVersionRefsId, std::move(key_0x46),
                          format::w6::ApplyKvOp::put,
                          std::move(enc_0x46.value())};
  return {};
}

TrainResult<TrainStepReportV21> MergeTrainCoordinatorV21::enqueue_merge_request(
    const TrainEnqueueRequestV21& req, const TrainPublicationCredentials& creds,
    std::uint64_t now_unix_s) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it =
      trains_.find(std::make_pair(req.repository_id, req.target_ref_name));
  if (it == trains_.end()) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::train_not_found, "Merge Train not registered for branch");
  }
  auto& ctx = it->second;

  if (ctx.state.queue.size() >= ctx.state.config.max_queue_depth) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::queue_full, "Merge Train max_queue_depth reached");
  }
  for (const auto& existing : ctx.state.queue) {
    if (existing.mr_id == req.mr_id) {
      return TrainResult<TrainStepReportV21>::failure(
          TrainErrc::duplicate_mr_in_train, "MR already queued in Merge Train");
    }
  }
  if (!commit_dag_.contains(req.mr_base_commit_id) ||
      !commit_dag_.contains(req.mr_head_commit_id)) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::invalid_argument, "MR base or head commit missing from DAG");
  }

  // Enforce trusted-target CODEOWNERS & revision-bound signed approval policy
  // BEFORE admitting MR to the Merge Train!
  const auto base_c = commit_dag_.get_commit(req.mr_base_commit_id);
  const auto cur_pol = load_current_trusted_policy(ctx);
  if (!base_c || !cur_pol) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::policy_rejected, "failed to resolve trusted target policy");
  }
  auto base_pol = policy::build_trusted_policy_snapshot_v21(
      ctx.state.target_ref_name, req.mr_base_commit_id,
      base_c.value().tree_root, ctx.branch_rule, ctx.group_snapshot,
      tree_store_, policy_blob_reader_);
  if (!base_pol) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::policy_rejected, base_pol.error().detail);
  }
  if (base_pol.value().codeowners.has_value() !=
          cur_pol.value().codeowners.has_value() ||
      (base_pol.value().codeowners.has_value() &&
       base_pol.value().codeowners->raw_content_digest !=
           cur_pol.value().codeowners->raw_content_digest)) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::policy_rejected,
        "MR approvals built against outdated trusted target CODEOWNERS");
  }

  policy::MergeRequestPolicyInputV21 pin;
  pin.expected_scope = scope_;
  pin.repository_id = req.repository_id;
  pin.mr_id = req.mr_id;
  pin.current_mr_revision = req.mr_revision;
  pin.mr_author_principal_id = req.mr_author_principal_id;
  pin.base_commit = req.mr_base_commit_id;
  pin.head_commit = req.mr_head_commit_id;
  pin.candidate_tree = req.mr_candidate_tree_id;
  pin.approvals = req.approvals;
  const auto pdec = policy::evaluate_merge_request_policy_v21(
      base_pol.value(), pin, tree_store_, trust_store_);
  if (!pdec || !pdec.value().allowed) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::policy_rejected,
        "Merge Request failed CODEOWNERS or revision-bound approval check");
  }

  MergeTrainEntryV21 entry;
  entry.mr_id = req.mr_id;
  entry.mr_revision = req.mr_revision;
  entry.mr_author_principal_id = req.mr_author_principal_id;
  entry.mr_base_commit_id = req.mr_base_commit_id;
  entry.mr_head_commit_id = req.mr_head_commit_id;
  entry.mr_candidate_tree_id = req.mr_candidate_tree_id;
  entry.approvals = req.approvals;
  ctx.state.queue.push_back(std::move(entry));

  TrainStepReportV21 report;
  if (const auto err =
          drive_window_and_promote_locked(ctx, creds, now_unix_s, report);
      err.code != TrainErrc::none) {
    return TrainResult<TrainStepReportV21>::failure(err.code, err.detail);
  }
  return TrainResult<TrainStepReportV21>::success(std::move(report));
}

TrainResult<TrainStepReportV21>
MergeTrainCoordinatorV21::submit_ci_check_receipt(
    const Uuid& repository_id, std::span<const Byte> target_ref_name,
    const checks::ScopedCiCheckReceiptV21& receipt,
    const std::optional<checks::CiArtifactManifestV21>& artifact_manifest,
    const TrainPublicationCredentials& creds, std::uint64_t now_unix_s) {
  std::lock_guard<std::mutex> lock(mu_);
  const Bytes ref_key(target_ref_name.begin(), target_ref_name.end());
  const auto it = trains_.find(std::make_pair(repository_id, ref_key));
  if (it == trains_.end()) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::train_not_found, "Merge Train not found");
  }
  auto& ctx = it->second;

  auto ing = ci_coordinator_.ingest_check_completed(
      receipt, artifact_manifest, now_unix_s, ctx.state.train_generation);
  if (!ing) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::ci_receipt_rejected, ing.error().detail);
  }

  TrainStepReportV21 report;
  for (std::size_t i = 0U; i < ctx.state.queue.size(); ++i) {
    auto& entry = ctx.state.queue[i];
    if (!entry.speculative_commit_id.has_value() ||
        *entry.speculative_commit_id != receipt.claims.candidate_commit ||
        entry.built_train_generation != receipt.claims.train_generation) {
      continue;
    }

    entry.active_lease_id.reset();
    if (ing.value().check_passed) {
      entry.ci_status = TrainCiStatus::passed;
    } else {
      // Predecessor CI failure: immediately evict failing entry AND cascade-
      // invalidate all descendants (bumping train_generation!) (G-14)!
      report.evictions.push_back(
          {entry.mr_id, TrainEvictionReason::ci_check_failed, std::nullopt});
      d4_pins_.unpin_collab_or_outbox_root(*entry.speculative_commit_id);
      ctx.state.queue.erase(ctx.state.queue.begin() +
                            static_cast<std::ptrdiff_t>(i));
      invalidate_from_index_locked(ctx, i, true);
    }
    break;
  }

  if (const auto err =
          drive_window_and_promote_locked(ctx, creds, now_unix_s, report);
      err.code != TrainErrc::none) {
    return TrainResult<TrainStepReportV21>::failure(err.code, err.detail);
  }
  return TrainResult<TrainStepReportV21>::success(std::move(report));
}

TrainResult<TrainStepReportV21>
MergeTrainCoordinatorV21::tick_deadlines_and_advance(
    const Uuid& repository_id, std::span<const Byte> target_ref_name,
    const TrainPublicationCredentials& creds, std::uint64_t now_unix_s) {
  std::lock_guard<std::mutex> lock(mu_);
  const Bytes ref_key(target_ref_name.begin(), target_ref_name.end());
  const auto it = trains_.find(std::make_pair(repository_id, ref_key));
  if (it == trains_.end()) {
    return TrainResult<TrainStepReportV21>::failure(
        TrainErrc::train_not_found, "Merge Train not found");
  }
  TrainStepReportV21 report;
  if (const auto err = drive_window_and_promote_locked(it->second, creds,
                                                       now_unix_s, report);
      err.code != TrainErrc::none) {
    return TrainResult<TrainStepReportV21>::failure(err.code, err.detail);
  }
  return TrainResult<TrainStepReportV21>::success(std::move(report));
}

std::optional<DurableMergeTrainStateV21>
MergeTrainCoordinatorV21::get_train_state(
    const Uuid& repository_id, std::span<const Byte> target_ref_name) const {
  std::lock_guard<std::mutex> lock(mu_);
  const Bytes ref_key(target_ref_name.begin(), target_ref_name.end());
  const auto it = trains_.find(std::make_pair(repository_id, ref_key));
  return it == trains_.end() ? std::nullopt
                             : std::make_optional(it->second.state);
}

std::map<Bytes, Bytes> MergeTrainCoordinatorV21::snapshot_0x46_kv() const {
  std::lock_guard<std::mutex> lock(mu_);
  return cf_kv_0x46_;
}

TrainError MergeTrainCoordinatorV21::recover_from_0x46_kv(
    const std::map<Bytes, Bytes>& cf_version_refs_kv) {
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& [k, v] : cf_version_refs_kv) {
    if (k.empty() || k.front() != kMergeTrainPrefix0x46) continue;
    auto dec = decode_merge_train_state_v21(v);
    if (!dec) return dec.error();
    const auto& st = dec.value();
    if (make_cf_merge_train_key_0x46(st.repository_id, st.target_ref_name) !=
        k) {
      return {TrainErrc::format_invalid,
              "0x46 key does not match decoded DurableMergeTrainStateV21"};
    }
    auto& ctx =
        trains_[std::make_pair(st.repository_id, st.target_ref_name)];
    ctx.state = st;
    cf_kv_0x46_[k] = v;
    ci_coordinator_.set_active_train_generation(st.repository_id,
                                                st.train_generation);
  }
  return {};
}

}  // namespace harnessfs::git::train
