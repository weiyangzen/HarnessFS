#include <harnessfs/git/checks/checks.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::git::checks;
using namespace harnessfs::platform::ports;

bool g_verbose = false;

void check_impl(bool ok, const char* expr, int line) {
  if (!ok) {
    std::cerr << "GIT-012 CHECK FAILED at line " << line << ": " << expr << "\n";
    std::abort();
  }
}

#define HFS_CHECK(expr) check_impl(static_cast<bool>(expr), #expr, __LINE__)

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

Uuid make_uuid(std::uint8_t tag, std::uint64_t lo = 1) {
  Uuid u{};
  u[0] = tag;
  for (std::size_t i = 0; i < 8; ++i) {
    u[8 + i] = static_cast<Byte>((lo >> (i * 8U)) & 0xFFU);
  }
  return u;
}

Digest256 make_digest(std::string_view label) {
  return platform::crypto::blake3_256(label);
}

struct RunnerActor {
  Digest256 principal_id{};
  Digest256 key_id{};
  std::uint64_t key_epoch{1};
  std::array<Byte, 32> seed{};
  Ed25519PublicKey pubkey{};
  ScopedKeyDescriptor descriptor{};
};

RunnerActor make_runner(std::string_view name, std::uint8_t seed_byte,
                        const AuthorityScope& scope,
                        KeyRole role = KeyRole::developer_ci) {
  RunnerActor r;
  r.principal_id = make_digest(std::string("runner-p:") + std::string(name));
  r.key_id = make_digest(std::string("runner-k:") + std::string(name));
  r.key_epoch = 1ULL;
  r.seed.fill(seed_byte);
  auto kp = platform::crypto::ed25519_from_seed(r.seed);
  HFS_CHECK(kp.has_value());
  r.pubkey = kp.value().public_key;
  r.descriptor = {r.key_id, role, 1ULL, r.pubkey, scope};
  return r;
}

RunnerLeaseV21 make_lease(const AuthorityScope& scope, const Uuid& repo_id,
                          const Uuid& lease_id, const Uuid& job_id,
                          std::uint32_t attempt, const Digest256& cand_commit,
                          const Digest256& cand_tree,
                          std::uint64_t train_gen,
                          const Digest256& runner_principal,
                          std::uint64_t issued_s, std::uint64_t expires_s) {
  RunnerLeaseV21 l;
  l.lease_id = lease_id;
  l.cluster_uuid = scope.cluster_uuid;
  l.repository_id = repo_id;
  l.authority_scope = scope.authority_scope_id;
  l.authority_epoch = scope.authority_epoch;
  l.job_id = job_id;
  l.attempt = attempt;
  l.candidate_commit = cand_commit;
  l.candidate_tree = cand_tree;
  l.pipeline_definition_digest = make_digest("pipeline-ci-v1");
  l.policy_root = make_digest("policy-root-v1");
  l.train_generation = train_gen;
  l.runner_principal_id = runner_principal;
  l.issued_unix_s = issued_s;
  l.expires_unix_s = expires_s;
  return l;
}

ScopedCiCheckClaimsV21 claims_from_lease(
    const RunnerLeaseV21& l, const RunnerActor& runner, std::int16_t exit_code,
    std::optional<Digest256> art_root = std::nullopt) {
  ScopedCiCheckClaimsV21 c;
  c.cluster_uuid = l.cluster_uuid;
  c.repository_id = l.repository_id;
  c.authority_scope = l.authority_scope;
  c.authority_epoch = l.authority_epoch;
  c.job_id = l.job_id;
  c.attempt = l.attempt;
  c.candidate_commit = l.candidate_commit;
  c.candidate_tree = l.candidate_tree;
  c.pipeline_definition_digest = l.pipeline_definition_digest;
  c.policy_root = l.policy_root;
  c.train_generation = l.train_generation;
  c.lease_id = l.lease_id;
  c.lease_expiry_unix_s = l.expires_unix_s;
  c.runner_principal_id = runner.principal_id;
  c.runner_key_id = runner.key_id;
  c.runner_key_epoch = runner.key_epoch;
  c.exit_status = exit_code;
  c.artifact_manifest_root = art_root;
  return c;
}

void test_scoped_ci_receipts_single_use_leases_and_hfgp_d4_pinning() {
  const AuthorityScope scope{make_uuid(0xC1), make_uuid(0xCE),
                             make_digest("scope-ci"), 9ULL};
  const Uuid repo_id = make_uuid(0xB1, 101);
  const Digest256 pol = make_digest("policy-root-v1");

  git::publication::RepositoryTxnStateMachine sm(
      scope, pol, make_digest("security-root-v1"));
  git::policy::ClusterSecurityTrustStore trust;
  const auto runner1 = make_runner("ext-runner-1", 0x31U, scope);
  const auto bad_role_runner =
      make_runner("node-role", 0x32U, scope, KeyRole::node_receipt);
  const auto revoked_runner = make_runner("revoked-runner", 0x33U, scope);
  HFS_CHECK(trust.register_principal_key(runner1.principal_id,
                                         runner1.descriptor)
                .code == git::policy::PolicyErrc::none);
  HFS_CHECK(trust.register_principal_key(bad_role_runner.principal_id,
                                         bad_role_runner.descriptor)
                .code == git::policy::PolicyErrc::none);
  HFS_CHECK(trust.register_principal_key(revoked_runner.principal_id,
                                         revoked_runner.descriptor)
                .code == git::policy::PolicyErrc::none);
  HFS_CHECK(trust.revoke_key_epoch(revoked_runner.key_id, 1ULL, 100ULL).code ==
            git::policy::PolicyErrc::none);

  HfgpD4ArtifactPinTracker d4_pins(&sm);
  ScopedCiCheckCoordinator coord(scope, trust, d4_pins);
  coord.set_active_train_generation(repo_id, 7ULL);

  // Build & verify CAS artifact manifest (sorted safe paths; reject .git / ..)
  const Digest256 blob_junit = make_digest("artifact:junit.xml");
  const Digest256 blob_cov = make_digest("artifact:coverage.lcov");
  CiArtifactManifestV21 bad_manifest{
      repo_id,
      make_uuid(0x10, 1),
      1U,
      {{to_bytes(".git/config"), blob_junit, 128ULL, 0U}},
      {}};
  HFS_CHECK(!compute_ci_artifact_manifest_root_v21(bad_manifest));

  CiArtifactManifestV21 manifest;
  manifest.repository_id = repo_id;
  manifest.job_id = make_uuid(0x10, 1);
  manifest.attempt = 1U;
  manifest.entries = {
      {to_bytes("reports/coverage.lcov"), blob_cov, 4096ULL, 0U},
      {to_bytes("reports/junit.xml"), blob_junit, 1024ULL, 0U},
  };
  manifest.manifest_root =
      compute_ci_artifact_manifest_root_v21(manifest).value();

  const auto enc_man = encode_ci_artifact_manifest_v21(manifest);
  HFS_CHECK(enc_man.has_value());
  const auto dec_man = decode_ci_artifact_manifest_v21(enc_man.value());
  HFS_CHECK(dec_man.has_value() && dec_man.value() == manifest);

  // 1. Issue active single-use lease & ingest valid SSHSIG CHECK_COMPLETED
  const Digest256 cand_c1 = make_digest("cand-commit-1");
  const Digest256 cand_t1 = make_digest("cand-tree-1");
  const auto lease1 =
      make_lease(scope, repo_id, make_uuid(0xA1, 1), manifest.job_id, 1U,
                 cand_c1, cand_t1, 7ULL, runner1.principal_id, 1000ULL, 1600ULL);
  HFS_CHECK(coord.issue_runner_lease(lease1).code == ChecksErrc::none);

  const auto claims1 =
      claims_from_lease(lease1, runner1, 0, manifest.manifest_root);
  const auto rcpt1 =
      sign_ci_check_receipt_v21(
          claims1, format::w6::HfevSigAlg::ssh_ed25519_sshsig, runner1.seed,
          runner1.pubkey, true)
          .value();

  const auto ing1 = coord.ingest_check_completed(rcpt1, manifest, 1200ULL, 1ULL);
  HFS_CHECK(ing1.has_value() && !ing1.value().idempotent_duplicate &&
            ing1.value().check_passed);
  HFS_CHECK(coord.has_passing_check(repo_id, cand_c1, 7ULL));
  HFS_CHECK(coord.get_lease(lease1.lease_id)->state ==
            RunnerLeaseState::consumed);

  // Verify HFGP v2.1 D_4 pinning for manifest root and referenced CAS blobs!
  HFS_CHECK(d4_pins.is_object_pinned_d4(manifest.manifest_root));
  HFS_CHECK(d4_pins.is_object_pinned_d4(blob_cov));
  HFS_CHECK(d4_pins.is_object_pinned_d4(blob_junit));
  HFS_CHECK(!format::detail::all_zero(
      d4_pins.compute_hfgp_d4_fence_slot_digest(1ULL, 2ULL)));

  // 2. Exact duplicate CI completion is idempotent!
  const auto dup_ing =
      coord.ingest_check_completed(rcpt1, manifest, 1250ULL, 2ULL);
  HFS_CHECK(dup_ing.has_value() && dup_ing.value().idempotent_duplicate &&
            dup_ing.value().receipt_digest == ing1.value().receipt_digest);

  // 3. Replaying/mutating receipt on already-consumed single-use lease rejected!
  auto replay_claims = claims1;
  replay_claims.exit_status = 1;
  const auto replay_rcpt =
      sign_ci_check_receipt_v21(replay_claims, format::w6::HfevSigAlg::ed25519,
                                runner1.seed, runner1.pubkey)
          .value();
  const auto replay_res =
      coord.ingest_check_completed(replay_rcpt, manifest, 1260ULL, 3ULL);
  HFS_CHECK(!replay_res &&
            replay_res.error().code ==
                ChecksErrc::lease_already_consumed_or_replayed);

  // 4. Expired lease_id rejected!
  const auto lease_exp =
      make_lease(scope, repo_id, make_uuid(0xE1, 2), make_uuid(0x10, 2), 1U,
                 cand_c1, cand_t1, 7ULL, runner1.principal_id, 1000ULL, 1500ULL);
  HFS_CHECK(coord.issue_runner_lease(lease_exp).code == ChecksErrc::none);
  const auto rcpt_exp =
      sign_ci_check_receipt_v21(claims_from_lease(lease_exp, runner1, 0),
                                format::w6::HfevSigAlg::ed25519, runner1.seed,
                                runner1.pubkey)
          .value();
  const auto exp_res =
      coord.ingest_check_completed(rcpt_exp, std::nullopt, 1501ULL, 4ULL);
  HFS_CHECK(!exp_res && exp_res.error().code == ChecksErrc::lease_expired);

  // 5. Wrong / invalidated train_generation rejected!
  const auto lease_gen7 =
      make_lease(scope, repo_id, make_uuid(0xE2, 3), make_uuid(0x10, 3), 1U,
                 cand_c1, cand_t1, 7ULL, runner1.principal_id, 1000ULL, 2000ULL);
  HFS_CHECK(coord.issue_runner_lease(lease_gen7).code == ChecksErrc::none);
  coord.set_active_train_generation(repo_id, 8ULL);  // Train advanced to gen 8!
  const auto rcpt_gen7 =
      sign_ci_check_receipt_v21(claims_from_lease(lease_gen7, runner1, 0),
                                format::w6::HfevSigAlg::ed25519, runner1.seed,
                                runner1.pubkey)
          .value();
  const auto stale_gen_res =
      coord.ingest_check_completed(rcpt_gen7, std::nullopt, 1200ULL, 5ULL);
  HFS_CHECK(!stale_gen_res &&
            stale_gen_res.error().code == ChecksErrc::stale_train_generation);

  // 6. Wrong KeyRole & revoked runner rejected!
  coord.set_active_train_generation(repo_id, 8ULL);
  const auto lease_role = make_lease(
      scope, repo_id, make_uuid(0xE3, 4), make_uuid(0x10, 4), 1U, cand_c1,
      cand_t1, 8ULL, bad_role_runner.principal_id, 1000ULL, 2000ULL);
  HFS_CHECK(coord.issue_runner_lease(lease_role).code == ChecksErrc::none);
  const auto rcpt_role =
      sign_ci_check_receipt_v21(
          claims_from_lease(lease_role, bad_role_runner, 0),
          format::w6::HfevSigAlg::ed25519, bad_role_runner.seed,
          bad_role_runner.pubkey)
          .value();
  const auto role_res =
      coord.ingest_check_completed(rcpt_role, std::nullopt, 1200ULL, 6ULL);
  HFS_CHECK(!role_res &&
            role_res.error().code == ChecksErrc::runner_role_violation);

  const auto lease_rev = make_lease(
      scope, repo_id, make_uuid(0xE4, 5), make_uuid(0x10, 5), 1U, cand_c1,
      cand_t1, 8ULL, revoked_runner.principal_id, 1000ULL, 2000ULL);
  HFS_CHECK(coord.issue_runner_lease(lease_rev).code == ChecksErrc::none);
  const auto rcpt_rev =
      sign_ci_check_receipt_v21(
          claims_from_lease(lease_rev, revoked_runner, 0),
          format::w6::HfevSigAlg::ed25519, revoked_runner.seed,
          revoked_runner.pubkey)
          .value();
  const auto rev_res =
      coord.ingest_check_completed(rcpt_rev, std::nullopt, 1200ULL, 7ULL);
  HFS_CHECK(!rev_res &&
            rev_res.error().code == ChecksErrc::runner_untrusted_or_revoked);
}

void test_at_least_once_webhook_outbox_allowlist_dead_letter_and_crash_resume() {
  const Uuid repo_id = make_uuid(0xB8, 88);
  const Uuid ep_id = make_uuid(0xE8, 1);

  TrustedWebhookAllowlistV21 allowlist;
  HFS_CHECK(allowlist.add_allowed_https_prefix("http://insecure.corp.example")
                .code == ChecksErrc::invalid_argument);
  HFS_CHECK(
      allowlist.add_allowed_https_prefix("https://user:pw@hooks.corp.example")
          .code == ChecksErrc::invalid_argument);
  HFS_CHECK(
      allowlist.add_allowed_https_prefix("https://hooks.corp.example/forge")
          .code == ChecksErrc::none);

  // Non-allowlisted & host-prefix-spoofing URLs rejected!
  HFS_CHECK(
      allowlist.is_url_allowed("https://hooks.corp.example/forge/events"));
  HFS_CHECK(!allowlist.is_url_allowed(
      "https://hooks.corp.example.attacker.example/forge/events"));
  HFS_CHECK(!allowlist.is_url_allowed(
      "https://hooks.corp.example/forge_evil/events"));
  HFS_CHECK(!allowlist.is_url_allowed("https://other.corp.example/webhook"));

  HfgpD4ArtifactPinTracker d4_pins;
  TransactionalWebhookOutbox outbox(allowlist, &d4_pins);

  // Non-allowlisted endpoint config rejected
  OutboxEndpointConfigV21 bad_ep{
      ep_id, 1ULL, "https://other.corp.example/webhook", 3U, 500ULL, 5000ULL,
      true};
  HFS_CHECK(outbox.upsert_endpoint_config(bad_ep).code ==
            ChecksErrc::destination_not_allowlisted);

  OutboxEndpointConfigV21 ep_v1{
      ep_id, 1ULL, "https://hooks.corp.example/forge/events", 3U, 500ULL,
      5000ULL, true};
  HFS_CHECK(outbox.upsert_endpoint_config(ep_v1).code == ChecksErrc::none);

  // Enqueue Event 1 under config_version = 1
  const Digest256 ev1_id = make_digest("hfev-event-1");
  const Bytes ev1_payload = to_bytes("{\"event_id\":\"1\"}");
  auto enq1 =
      outbox.enqueue_event(repo_id, ev1_id, ep_id, ev1_payload, 10000ULL, 1ULL);
  HFS_CHECK(enq1.has_value() && !enq1.value().deduplicated_existing &&
            enq1.value().message.outbox_sequence == 1ULL &&
            enq1.value().message.endpoint_config_version == 1ULL);
  HFS_CHECK(d4_pins.is_object_pinned_d4(enq1.value().message.payload_digest));

  // Duplicate enqueue of same (repo, endpoint, stable_event_id) deduplicates!
  auto enq1_dup =
      outbox.enqueue_event(repo_id, ev1_id, ep_id, ev1_payload, 10005ULL, 2ULL);
  HFS_CHECK(enq1_dup.has_value() && enq1_dup.value().deduplicated_existing &&
            enq1_dup.value().message.outbox_sequence == 1ULL);

  // Upgrade endpoint config to version 2 (regressing to version 1 fails!)
  OutboxEndpointConfigV21 ep_v2 = ep_v1;
  ep_v2.config_version = 2ULL;
  ep_v2.destination_url = "https://hooks.corp.example/forge/v2";
  HFS_CHECK(outbox.upsert_endpoint_config(ep_v2).code == ChecksErrc::none);
  OutboxEndpointConfigV21 ep_regress = ep_v1;
  ep_regress.destination_url = "https://hooks.corp.example/forge/v0";
  HFS_CHECK(outbox.upsert_endpoint_config(ep_regress).code ==
            ChecksErrc::stale_endpoint_config_version);

  // Enqueue Event 2 (will exhaust retries -> dead_letter) and Event 3 (will
  // survive crash and resume cleanly!)
  const Digest256 ev2_id = make_digest("hfev-event-2-poison");
  const Digest256 ev3_id = make_digest("hfev-event-3-crash-resume");
  auto enq2 = outbox.enqueue_event(repo_id, ev2_id, ep_id,
                                   to_bytes("{\"event_id\":\"2\"}"), 10010ULL);
  auto enq3 = outbox.enqueue_event(repo_id, ev3_id, ep_id,
                                   to_bytes("{\"event_id\":\"3\"}"), 10020ULL);
  HFS_CHECK(enq2.has_value() && enq2.value().message.outbox_sequence == 2ULL &&
            enq2.value().message.endpoint_config_version == 2ULL);
  HFS_CHECK(enq3.has_value() && enq3.value().message.outbox_sequence == 3ULL);

  // Deliver Event 1 (HTTP 200 OK) -> unpinned from D_4, watermark = 1
  auto att1 = outbox.record_delivery_attempt(repo_id, 1ULL, 200, 10100ULL);
  HFS_CHECK(att1.has_value() &&
            att1.value().updated_message.state ==
                OutboxDeliveryState::delivered);
  HFS_CHECK(!d4_pins.is_object_pinned_d4(enq1.value().message.payload_digest));
  HFS_CHECK(outbox.acked_contiguous_watermark(repo_id) == 1ULL);

  // Event 2 fails 3 times (503, 502, 500) -> bounded backoff then dead_letter!
  auto f1 = outbox.record_delivery_attempt(repo_id, 2ULL, 503, 10200ULL);
  HFS_CHECK(f1.has_value() &&
            f1.value().updated_message.state ==
                OutboxDeliveryState::retry_scheduled &&
            f1.value().updated_message.next_visible_unix_ms == 10700ULL);
  // Before 10700 ms, Event 2 is backed off while Event 3 IS due!
  const auto due_mid = outbox.poll_due_deliveries(repo_id, 10500ULL);
  HFS_CHECK(due_mid.size() == 1U && due_mid[0].outbox_sequence == 3ULL);

  auto f2 = outbox.record_delivery_attempt(repo_id, 2ULL, 502, 10700ULL);
  HFS_CHECK(f2.has_value() &&
            f2.value().updated_message.state ==
                OutboxDeliveryState::retry_scheduled &&
            f2.value().updated_message.next_visible_unix_ms == 11700ULL);

  auto f3 = outbox.record_delivery_attempt(repo_id, 2ULL, 500, 11700ULL,
                                           "downstream_500");
  HFS_CHECK(f3.has_value() &&
            f3.value().updated_message.state ==
                OutboxDeliveryState::dead_letter &&
            f3.value().updated_message.dead_letter_reason == "downstream_500");
  HFS_CHECK(outbox.acked_contiguous_watermark(repo_id) == 2ULL);

  // Simulate at-least-once consumer delivering Event 3 to receiver BEFORE
  // crashing prior to recording ack in RocksDB 0x48!
  std::set<Digest256> receiver_dedup_ledger;
  std::size_t side_effects_applied = 0U;
  auto receiver_handle = [&](const OutboxMessageV21& msg) {
    if (receiver_dedup_ledger.insert(msg.stable_event_id).second) {
      ++side_effects_applied;
    }
  };
  receiver_handle(due_mid[0]);
  HFS_CHECK(side_effects_applied == 1U);

  // Crash & recover a fresh TransactionalWebhookOutbox from persisted 0x48 KV!
  const auto persisted_0x48 = outbox.snapshot_0x48_kv();
  HfgpD4ArtifactPinTracker recovered_d4;
  TransactionalWebhookOutbox recovered(allowlist, &recovered_d4);
  HFS_CHECK(recovered.upsert_endpoint_config(ep_v2).code == ChecksErrc::none);
  HFS_CHECK(recovered.recover_from_0x48_kv(persisted_0x48, 10ULL).code ==
            ChecksErrc::none);

  // Resumed consumer polls ONLY Event 3 (seq 1 delivered, seq 2 dead_letter)!
  const auto due_after_crash =
      recovered.poll_due_deliveries(repo_id, 12000ULL);
  HFS_CHECK(due_after_crash.size() == 1U &&
            due_after_crash[0].outbox_sequence == 3ULL &&
            due_after_crash[0].stable_event_id == ev3_id);
  HFS_CHECK(recovered_d4.is_object_pinned_d4(due_after_crash[0].payload_digest));

  // Receiver deduplicates redelivered Event 3 via stable_event_id!
  receiver_handle(due_after_crash[0]);
  HFS_CHECK(side_effects_applied == 1U);

  auto ack3 = recovered.record_delivery_attempt(repo_id, 3ULL, 202, 12100ULL);
  HFS_CHECK(ack3.has_value() &&
            ack3.value().updated_message.state ==
                OutboxDeliveryState::delivered);
  HFS_CHECK(recovered.acked_contiguous_watermark(repo_id) == 3ULL);

  // Concurrent TSan stress test
  std::vector<std::thread> workers;
  std::atomic<std::size_t> ok_cnt{0};
  for (std::uint64_t tid = 0; tid < 6U; ++tid) {
    workers.emplace_back([&, tid]() {
      const Digest256 eid =
          make_digest("concurrent-ev-" + std::to_string(tid));
      auto e = recovered.enqueue_event(repo_id, eid, ep_id,
                                       to_bytes("{\"ok\":true}"), 20000ULL);
      HFS_CHECK(e.has_value());
      auto a = recovered.record_delivery_attempt(
          repo_id, e.value().message.outbox_sequence, 200, 20100ULL);
      HFS_CHECK(a.has_value());
      ok_cnt.fetch_add(1U, std::memory_order_relaxed);
    });
  }
  for (auto& th : workers) th.join();
  HFS_CHECK(ok_cnt.load() == 6U);
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      g_verbose = true;
    } else {
      std::cerr << "git_checks_test: unknown flag '" << arg << "'\n";
      return 2;
    }
  }

  test_scoped_ci_receipts_single_use_leases_and_hfgp_d4_pinning();
  test_at_least_once_webhook_outbox_allowlist_dead_letter_and_crash_resume();

  if (g_verbose) {
    std::cout << "git_checks_test: all scoped CI receipt, HFGP D_4 & 0x48 outbox checks passed\n";
  }
  return 0;
}
