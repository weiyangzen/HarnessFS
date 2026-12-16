#include <harnessfs/git/checks/ci_receipts_and_leases.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <utility>

namespace harnessfs::git::checks {
namespace {

inline constexpr std::array<Byte, 4> kArtifactManifestMagic{'H', 'F', 'C', 'A'};
inline constexpr std::string_view kArtifactRootDomain =
    format::w6::domain_tag("HFS-CI-ARTIFACT-v2.1");
inline constexpr std::string_view kD4InvDomain =
    format::w6::domain_tag("HFS-GC-D4-INV-v2.1");
inline constexpr std::string_view kCiSigDomain =
    format::w6::domain_tag("HFS-CI-CHECK-SIG-v2.1");
inline constexpr std::string_view kCiReceiptIdDomain =
    format::w6::domain_tag("HFS-CI-RCPT-ID-v2.1");

[[nodiscard]] bool validate_artifact_entries(
    const CiArtifactManifestV21& m) noexcept {
  if (format::detail::all_zero(m.repository_id) ||
      format::detail::all_zero(m.job_id) || m.attempt == 0U ||
      m.entries.size() > 4096U) {
    return false;
  }
  for (std::size_t i = 0; i < m.entries.size(); ++i) {
    const auto& e = m.entries[i];
    if (!format::w6::is_valid_hfcm_scope_path(e.relative_path) ||
        format::detail::all_zero(e.blob_cid) || e.executable > 1U) {
      return false;
    }
    if (i > 0U &&
        !std::lexicographical_compare(
            m.entries[i - 1U].relative_path.begin(),
            m.entries[i - 1U].relative_path.end(), e.relative_path.begin(),
            e.relative_path.end())) {
      return false;
    }
  }
  return true;
}

void write_artifact_body(format::Writer& w, const CiArtifactManifestV21& m) {
  w.fixed(m.repository_id);
  w.fixed(m.job_id);
  w.u32(m.attempt);
  w.u32(static_cast<std::uint32_t>(m.entries.size()));
  for (const auto& e : m.entries) {
    w.var16(e.relative_path);
    w.fixed(e.blob_cid);
    w.u64(e.logical_bytes);
    w.u8(e.executable);
  }
}

[[nodiscard]] bool validate_ci_claims(const ScopedCiCheckClaimsV21& c) noexcept {
  return !format::detail::all_zero(c.cluster_uuid) &&
         !format::detail::all_zero(c.repository_id) &&
         !format::detail::all_zero(c.authority_scope) &&
         c.authority_epoch > 0U && !format::detail::all_zero(c.job_id) &&
         c.attempt > 0U && !format::detail::all_zero(c.candidate_commit) &&
         !format::detail::all_zero(c.candidate_tree) &&
         !format::detail::all_zero(c.pipeline_definition_digest) &&
         !format::detail::all_zero(c.policy_root) &&
         !format::detail::all_zero(c.lease_id) &&
         c.lease_expiry_unix_s > 0U &&
         !format::detail::all_zero(c.runner_principal_id) &&
         !format::detail::all_zero(c.runner_key_id) &&
         c.runner_key_epoch > 0U &&
         (!c.artifact_manifest_root.has_value() ||
          !format::detail::all_zero(*c.artifact_manifest_root));
}

void write_ci_claims(format::Writer& w, const ScopedCiCheckClaimsV21& c) {
  w.fixed(c.cluster_uuid);
  w.fixed(c.repository_id);
  w.fixed(c.authority_scope);
  w.u64(c.authority_epoch);
  w.fixed(c.job_id);
  w.u32(c.attempt);
  w.fixed(c.candidate_commit);
  w.fixed(c.candidate_tree);
  w.fixed(c.pipeline_definition_digest);
  w.fixed(c.policy_root);
  w.u64(c.train_generation);
  w.fixed(c.lease_id);
  w.u64(c.lease_expiry_unix_s);
  w.fixed(c.runner_principal_id);
  w.fixed(c.runner_key_id);
  w.u64(c.runner_key_epoch);
  w.i16(c.exit_status);
  w.opt_d32(c.artifact_manifest_root);
}

[[nodiscard]] Digest256 compute_full_receipt_digest(
    const ScopedCiCheckReceiptV21& r) {
  format::Writer w(400U + r.signature.size());
  write_ci_claims(w, r.claims);
  w.u8(static_cast<Byte>(r.sig_alg));
  w.var16(r.signature);
  platform::crypto::Blake3Hasher h;
  h.update(kCiReceiptIdDomain);
  h.update(w.bytes());
  return h.finalize();
}

}  // namespace

ChecksResult<Digest256> compute_ci_artifact_manifest_root_v21(
    const CiArtifactManifestV21& manifest) {
  if (!validate_artifact_entries(manifest)) {
    return ChecksResult<Digest256>::failure(
        ChecksErrc::invalid_artifact_manifest,
        "invalid or unsorted CiArtifactManifestV21");
  }
  format::Writer w(64U + manifest.entries.size() * 64U);
  write_artifact_body(w, manifest);
  platform::crypto::Blake3Hasher h;
  h.update(kArtifactRootDomain);
  h.update(w.bytes());
  return ChecksResult<Digest256>::success(h.finalize());
}

ChecksResult<Bytes> encode_ci_artifact_manifest_v21(
    const CiArtifactManifestV21& manifest) {
  const auto root = compute_ci_artifact_manifest_root_v21(manifest);
  if (!root) {
    return ChecksResult<Bytes>::failure(root.error().code, root.error().detail);
  }
  if (!format::detail::all_zero(manifest.manifest_root) &&
      manifest.manifest_root != root.value()) {
    return ChecksResult<Bytes>::failure(
        ChecksErrc::invalid_artifact_manifest,
        "CiArtifactManifestV21 manifest_root mismatch");
  }
  format::Writer w(96U + manifest.entries.size() * 64U);
  write_artifact_body(w, manifest);
  w.fixed(root.value());
  return ChecksResult<Bytes>::success(format::detail::encode_frame(
      kArtifactManifestMagic, format::w6::kForgeV21Version, w.bytes()));
}

ChecksResult<CiArtifactManifestV21> decode_ci_artifact_manifest_v21(
    std::span<const Byte> bytes) {
  auto frame = format::detail::decode_frame(
      bytes, kArtifactManifestMagic, {2, 1, 1}, 4U * 1024U * 1024U);
  if (!frame) {
    return ChecksResult<CiArtifactManifestV21>::failure(
        ChecksErrc::format_invalid, "bad HFCA artifact manifest frame");
  }
  format::detail::Reader r(frame.value().payload);
  CiArtifactManifestV21 m;
  std::uint32_t cnt = 0;
  if (!r.fixed(m.repository_id) || !r.fixed(m.job_id) || !r.u32(m.attempt) ||
      !r.u32(cnt) || cnt > 4096U) {
    return ChecksResult<CiArtifactManifestV21>::failure(
        ChecksErrc::format_invalid, "malformed HFCA header");
  }
  m.entries.reserve(cnt);
  for (std::uint32_t i = 0; i < cnt; ++i) {
    CiArtifactEntryV21 e;
    if (!r.var16(e.relative_path, format::w6::kMaxHfcmScopePathBytes) ||
        !r.fixed(e.blob_cid) || !r.u64(e.logical_bytes) ||
        !r.u8(e.executable)) {
      return ChecksResult<CiArtifactManifestV21>::failure(
          ChecksErrc::format_invalid, "truncated HFCA entry");
    }
    m.entries.push_back(std::move(e));
  }
  if (!r.fixed(m.manifest_root) || r.remaining() != 0U) {
    return ChecksResult<CiArtifactManifestV21>::failure(
        ChecksErrc::format_invalid, "trailing bytes in HFCA");
  }
  const auto expected = compute_ci_artifact_manifest_root_v21(m);
  if (!expected || expected.value() != m.manifest_root) {
    return ChecksResult<CiArtifactManifestV21>::failure(
        ChecksErrc::invalid_artifact_manifest,
        "HFCA manifest_root verification failed");
  }
  return ChecksResult<CiArtifactManifestV21>::success(std::move(m));
}

HfgpD4ArtifactPinTracker::HfgpD4ArtifactPinTracker(
    platform::ports::w6::Wave6MetadataStateMachinePort* sm) noexcept
    : sm_(sm) {}

ChecksError HfgpD4ArtifactPinTracker::pin_artifact_manifest(
    const CiArtifactManifestV21& manifest, std::uint64_t raft_seq) {
  const auto root = compute_ci_artifact_manifest_root_v21(manifest);
  if (!root) return root.error();
  if (!format::detail::all_zero(manifest.manifest_root) &&
      manifest.manifest_root != root.value()) {
    return {ChecksErrc::invalid_artifact_manifest,
            "manifest_root does not match computed digest"};
  }
  CiArtifactManifestV21 stored = manifest;
  stored.manifest_root = root.value();

  {
    std::lock_guard<std::mutex> lock(mu_);
    if (manifests_.find(root.value()) == manifests_.end()) {
      for (const auto& e : stored.entries) {
        blob_ref_counts_[e.blob_cid] += 1U;
      }
      manifests_.emplace(root.value(), std::move(stored));
    }
    live_roots_.insert(root.value());
  }
  if (sm_ != nullptr) {
    (void)sm_->record_typed_dirty_root(kGcSlotCollabAndCiD4, root.value(),
                                       raft_seq);
  }
  return {};
}

ChecksError HfgpD4ArtifactPinTracker::pin_collab_or_outbox_root(
    const Digest256& root_digest, std::uint64_t raft_seq) {
  if (format::detail::all_zero(root_digest)) {
    return {ChecksErrc::invalid_argument, "zero D_4 root_digest"};
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    live_roots_.insert(root_digest);
  }
  if (sm_ != nullptr) {
    (void)sm_->record_typed_dirty_root(kGcSlotCollabAndCiD4, root_digest,
                                       raft_seq);
  }
  return {};
}

void HfgpD4ArtifactPinTracker::unpin_collab_or_outbox_root(
    const Digest256& root_digest) {
  std::lock_guard<std::mutex> lock(mu_);
  live_roots_.erase(root_digest);
}

bool HfgpD4ArtifactPinTracker::is_object_pinned_d4(
    const Digest256& digest) const {
  std::lock_guard<std::mutex> lock(mu_);
  if (live_roots_.find(digest) != live_roots_.end()) return true;
  const auto bit = blob_ref_counts_.find(digest);
  return bit != blob_ref_counts_.end() && bit->second > 0U;
}

std::size_t HfgpD4ArtifactPinTracker::pinned_manifest_count() const {
  std::lock_guard<std::mutex> lock(mu_);
  return manifests_.size();
}

Digest256 HfgpD4ArtifactPinTracker::compute_d4_inventory_merkle_root() const {
  std::lock_guard<std::mutex> lock(mu_);
  platform::crypto::Blake3Hasher h;
  h.update(kD4InvDomain);
  h.update_le32(static_cast<std::uint32_t>(live_roots_.size()));
  for (const auto& r : live_roots_) h.update(r);
  h.update_le32(static_cast<std::uint32_t>(blob_ref_counts_.size()));
  for (const auto& [cid, cnt] : blob_ref_counts_) {
    if (cnt > 0U) {
      h.update(cid);
      h.update_le32(cnt);
    }
  }
  return h.finalize();
}

Digest256 HfgpD4ArtifactPinTracker::compute_hfgp_d4_fence_slot_digest(
    std::uint64_t frozen_seq, std::uint64_t checked_at_seq) const {
  const Digest256 inv_root = compute_d4_inventory_merkle_root();
  std::size_t active_refs = 0U;
  {
    std::lock_guard<std::mutex> lock(mu_);
    active_refs = live_roots_.size();
  }
  const format::ReferenceFenceV2 fence{checked_at_seq, active_refs};
  return format::w6::compute_gc_fence_slot_v21(kGcSlotCollabAndCiD4, frozen_seq,
                                               fence, inv_root);
}

ChecksResult<Digest256> compute_ci_check_signing_digest_v21(
    const ScopedCiCheckClaimsV21& claims, format::w6::HfevSigAlg sig_alg) {
  const auto alg_raw = static_cast<std::uint8_t>(sig_alg);
  if ((alg_raw != 1U && alg_raw != 2U) || !validate_ci_claims(claims)) {
    return ChecksResult<Digest256>::failure(
        ChecksErrc::invalid_argument,
        "invalid ScopedCiCheckClaimsV21 or sig_alg");
  }
  format::Writer w(340U);
  write_ci_claims(w, claims);
  platform::crypto::Blake3Hasher h;
  h.update(kCiSigDomain);
  h.update(std::span<const Byte>(&alg_raw, 1U));
  h.update(w.bytes());
  return ChecksResult<Digest256>::success(h.finalize());
}

ChecksResult<ScopedCiCheckReceiptV21> sign_ci_check_receipt_v21(
    const ScopedCiCheckClaimsV21& claims, format::w6::HfevSigAlg sig_alg,
    std::span<const Byte, 32> runner_ed25519_seed,
    const Ed25519PublicKey& runner_public_key, bool pem_armor_sshsig) {
  const auto kp = platform::crypto::ed25519_from_seed(runner_ed25519_seed);
  if (!kp || kp.value().public_key != runner_public_key) {
    return ChecksResult<ScopedCiCheckReceiptV21>::failure(
        ChecksErrc::invalid_argument, "runner seed does not match public_key");
  }
  const auto digest = compute_ci_check_signing_digest_v21(claims, sig_alg);
  if (!digest) {
    return ChecksResult<ScopedCiCheckReceiptV21>::failure(
        digest.error().code, digest.error().detail);
  }
  ScopedCiCheckReceiptV21 out;
  out.claims = claims;
  out.sig_alg = sig_alg;
  if (sig_alg == format::w6::HfevSigAlg::ed25519) {
    const auto sig = platform::crypto::ed25519_sign(
        runner_ed25519_seed, std::span<const Byte>(digest.value()));
    if (!sig) {
      return ChecksResult<ScopedCiCheckReceiptV21>::failure(
          ChecksErrc::signature_invalid, "Ed25519 CI sign failed");
    }
    out.signature.assign(sig.value().begin(), sig.value().end());
    return ChecksResult<ScopedCiCheckReceiptV21>::success(std::move(out));
  }
  auto sshsig = review::sign_sshsig_ed25519_v1(
      runner_ed25519_seed, runner_public_key, kCiReceiptSshSigNamespace,
      std::span<const Byte>(digest.value()), pem_armor_sshsig);
  if (!sshsig) {
    return ChecksResult<ScopedCiCheckReceiptV21>::failure(
        ChecksErrc::signature_invalid, sshsig.error().detail);
  }
  out.signature = std::move(sshsig.value());
  return ChecksResult<ScopedCiCheckReceiptV21>::success(std::move(out));
}

ChecksError verify_ci_check_receipt_crypto_v21(
    const ScopedCiCheckReceiptV21& receipt,
    const Ed25519PublicKey& runner_public_key) {
  const auto digest =
      compute_ci_check_signing_digest_v21(receipt.claims, receipt.sig_alg);
  if (!digest) return digest.error();
  if (receipt.sig_alg == format::w6::HfevSigAlg::ed25519) {
    if (receipt.signature.size() != 64U) {
      return {ChecksErrc::signature_invalid, "bad Ed25519 signature size"};
    }
    std::array<Byte, 64> sig64{};
    std::copy_n(receipt.signature.begin(), 64U, sig64.begin());
    if (format::detail::all_zero(sig64) ||
        !platform::crypto::ed25519_verify(
            runner_public_key, std::span<const Byte>(digest.value()), sig64)) {
      return {ChecksErrc::signature_invalid,
              "CI CHECK_COMPLETED Ed25519 signature invalid"};
    }
    return {};
  }
  if (receipt.sig_alg == format::w6::HfevSigAlg::ssh_ed25519_sshsig) {
    if (review::verify_sshsig_ed25519_v1(
            receipt.signature, runner_public_key, kCiReceiptSshSigNamespace,
            std::span<const Byte>(digest.value()))
            .code != review::ReviewErrc::none) {
      return {ChecksErrc::signature_invalid,
              "CI CHECK_COMPLETED SSHSIG verification failed"};
    }
    return {};
  }
  return {ChecksErrc::signature_invalid, "unsupported CI HfevSigAlg"};
}

ScopedCiCheckCoordinator::ScopedCiCheckCoordinator(
    const AuthorityScope& live_scope,
    const policy::ClusterSecurityTrustStore& trust_store,
    HfgpD4ArtifactPinTracker& pin_tracker) noexcept
    : live_scope_(live_scope),
      trust_store_(trust_store),
      pin_tracker_(pin_tracker) {}

void ScopedCiCheckCoordinator::set_active_train_generation(
    const Uuid& repository_id, std::uint64_t train_generation) {
  std::lock_guard<std::mutex> lock(mu_);
  active_train_gen_by_repo_[repository_id] = train_generation;
}

ChecksError ScopedCiCheckCoordinator::issue_runner_lease(
    const RunnerLeaseV21& lease) {
  if (format::detail::all_zero(lease.lease_id) ||
      lease.cluster_uuid != live_scope_.cluster_uuid ||
      lease.authority_scope != live_scope_.authority_scope_id ||
      lease.authority_epoch != live_scope_.authority_epoch ||
      format::detail::all_zero(lease.repository_id) ||
      format::detail::all_zero(lease.job_id) || lease.attempt == 0U ||
      format::detail::all_zero(lease.candidate_commit) ||
      format::detail::all_zero(lease.candidate_tree) ||
      format::detail::all_zero(lease.pipeline_definition_digest) ||
      format::detail::all_zero(lease.policy_root) ||
      format::detail::all_zero(lease.runner_principal_id) ||
      lease.issued_unix_s == 0U || lease.expires_unix_s <= lease.issued_unix_s ||
      lease.state != RunnerLeaseState::active) {
    return {ChecksErrc::invalid_argument, "invalid RunnerLeaseV21"};
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (leases_.find(lease.lease_id) != leases_.end()) {
    return {ChecksErrc::invalid_argument, "duplicate RunnerLeaseV21 lease_id"};
  }
  leases_.emplace(lease.lease_id, lease);
  return {};
}

ChecksError ScopedCiCheckCoordinator::revoke_or_expire_lease(
    const Uuid& lease_id) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = leases_.find(lease_id);
  if (it == leases_.end()) {
    return {ChecksErrc::lease_not_found, "unknown lease_id"};
  }
  if (it->second.state == RunnerLeaseState::active) {
    it->second.state = RunnerLeaseState::expired_or_revoked;
  }
  return {};
}

std::optional<RunnerLeaseV21> ScopedCiCheckCoordinator::get_lease(
    const Uuid& lease_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = leases_.find(lease_id);
  return it == leases_.end() ? std::nullopt : std::make_optional(it->second);
}

ChecksResult<IngestedCiCheckOutcomeV21>
ScopedCiCheckCoordinator::ingest_check_completed(
    const ScopedCiCheckReceiptV21& receipt,
    const std::optional<CiArtifactManifestV21>& artifact_manifest,
    std::uint64_t now_unix_s, std::uint64_t raft_seq) {
  const auto& c = receipt.claims;
  if (!validate_ci_claims(c)) {
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::invalid_argument, "invalid ScopedCiCheckClaimsV21");
  }
  if (c.cluster_uuid != live_scope_.cluster_uuid ||
      c.authority_scope != live_scope_.authority_scope_id ||
      c.authority_epoch != live_scope_.authority_epoch) {
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::authority_scope_mismatch,
        "CI receipt cluster/authority_scope/epoch mismatch");
  }

  policy::SignerTrustStatus trust_st = policy::SignerTrustStatus::unknown_key;
  const auto key_res = trust_store_.verify_signer_trust(
      c.runner_principal_id, c.runner_key_id, c.runner_key_epoch, live_scope_,
      &trust_st, platform::ports::KeyRole::developer_ci);
  if (!key_res) {
    const ChecksErrc code =
        trust_st == policy::SignerTrustStatus::wrong_key_role
            ? ChecksErrc::runner_role_violation
            : (trust_st == policy::SignerTrustStatus::scope_mismatch
                   ? ChecksErrc::authority_scope_mismatch
                   : ChecksErrc::runner_untrusted_or_revoked);
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        code, key_res.error().detail);
  }
  if (const auto sig_err =
          verify_ci_check_receipt_crypto_v21(receipt, key_res.value().public_key);
      sig_err.code != ChecksErrc::none) {
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(sig_err.code,
                                                            sig_err.detail);
  }

  if (c.artifact_manifest_root.has_value() != artifact_manifest.has_value()) {
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::invalid_artifact_manifest,
        "artifact_manifest_root presence does not match manifest payload");
  }
  if (artifact_manifest.has_value()) {
    if (artifact_manifest->repository_id != c.repository_id ||
        artifact_manifest->job_id != c.job_id ||
        artifact_manifest->attempt != c.attempt) {
      return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
          ChecksErrc::invalid_artifact_manifest,
          "artifact manifest repo/job/attempt mismatch");
    }
    const auto mroot =
        compute_ci_artifact_manifest_root_v21(*artifact_manifest);
    if (!mroot || mroot.value() != *c.artifact_manifest_root) {
      return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
          ChecksErrc::invalid_artifact_manifest,
          "artifact_manifest_root digest mismatch");
    }
  }

  const Digest256 rcpt_digest = compute_full_receipt_digest(receipt);

  std::unique_lock<std::mutex> lock(mu_);
  const auto lit = leases_.find(c.lease_id);
  if (lit == leases_.end()) {
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::lease_not_found, "unknown runner lease_id");
  }
  auto& lease = lit->second;

  if (lease.state == RunnerLeaseState::consumed) {
    const auto cit = consumed_by_lease_.find(c.lease_id);
    if (cit != consumed_by_lease_.end() &&
        cit->second.receipt_digest == rcpt_digest) {
      IngestedCiCheckOutcomeV21 dup = cit->second.outcome;
      dup.idempotent_duplicate = true;
      return ChecksResult<IngestedCiCheckOutcomeV21>::success(std::move(dup));
    }
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::lease_already_consumed_or_replayed,
        "single-use runner lease already consumed by different receipt");
  }

  if (lease.state == RunnerLeaseState::expired_or_revoked ||
      now_unix_s > lease.expires_unix_s ||
      c.lease_expiry_unix_s != lease.expires_unix_s) {
    if (now_unix_s > lease.expires_unix_s) {
      lease.state = RunnerLeaseState::expired_or_revoked;
    }
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::lease_expired, "runner lease expired or expiry mismatch");
  }

  if (c.train_generation != lease.train_generation) {
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::stale_train_generation,
        "receipt train_generation does not match lease");
  }
  if (const auto tgit = active_train_gen_by_repo_.find(c.repository_id);
      tgit != active_train_gen_by_repo_.end() &&
      c.train_generation != tgit->second) {
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::stale_train_generation,
        "receipt train_generation invalidated by active Merge Train advance");
  }

  if (c.repository_id != lease.repository_id || c.job_id != lease.job_id ||
      c.attempt != lease.attempt ||
      c.candidate_commit != lease.candidate_commit ||
      c.candidate_tree != lease.candidate_tree ||
      c.pipeline_definition_digest != lease.pipeline_definition_digest ||
      c.policy_root != lease.policy_root ||
      c.runner_principal_id != lease.runner_principal_id) {
    return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
        ChecksErrc::receipt_claim_mismatch,
        "CI CHECK_COMPLETED claim does not match active RunnerLeaseV21");
  }

  // Pin artifact manifest under HFGP v2.1 D_4 BEFORE consuming lease.
  if (artifact_manifest.has_value()) {
    lock.unlock();
    const auto perr =
        pin_tracker_.pin_artifact_manifest(*artifact_manifest, raft_seq);
    if (perr.code != ChecksErrc::none) {
      return ChecksResult<IngestedCiCheckOutcomeV21>::failure(perr.code,
                                                              perr.detail);
    }
    lock.lock();
    // Re-verify lease wasn't concurrently consumed while unlocked.
    const auto re_it = leases_.find(c.lease_id);
    if (re_it == leases_.end() ||
        re_it->second.state != RunnerLeaseState::active) {
      const auto cit = consumed_by_lease_.find(c.lease_id);
      if (cit != consumed_by_lease_.end() &&
          cit->second.receipt_digest == rcpt_digest) {
        IngestedCiCheckOutcomeV21 dup = cit->second.outcome;
        dup.idempotent_duplicate = true;
        return ChecksResult<IngestedCiCheckOutcomeV21>::success(std::move(dup));
      }
      return ChecksResult<IngestedCiCheckOutcomeV21>::failure(
          ChecksErrc::lease_already_consumed_or_replayed,
          "concurrent runner lease consumption race");
    }
  }

  lit->second.state = RunnerLeaseState::consumed;

  IngestedCiCheckOutcomeV21 out;
  out.receipt_digest = rcpt_digest;
  out.idempotent_duplicate = false;
  out.check_passed = (c.exit_status == 0);
  out.hfev_payload = {c.job_id,
                      c.attempt,
                      c.candidate_commit,
                      c.candidate_tree,
                      c.pipeline_definition_digest,
                      c.train_generation,
                      c.lease_id,
                      c.exit_status,
                      c.artifact_manifest_root};

  if (out.check_passed) {
    passing_candidates_.emplace(c.repository_id, c.candidate_commit,
                                c.train_generation);
  }
  consumed_by_lease_.emplace(c.lease_id, ConsumedRecord{rcpt_digest, out});
  return ChecksResult<IngestedCiCheckOutcomeV21>::success(std::move(out));
}

bool ScopedCiCheckCoordinator::has_passing_check(
    const Uuid& repository_id, const Digest256& candidate_commit,
    std::uint64_t train_generation) const {
  std::lock_guard<std::mutex> lock(mu_);
  return passing_candidates_.find(std::make_tuple(
             repository_id, candidate_commit, train_generation)) !=
         passing_candidates_.end();
}

}  // namespace harnessfs::git::checks
