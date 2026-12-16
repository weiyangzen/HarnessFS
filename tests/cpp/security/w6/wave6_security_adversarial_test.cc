#include <harnessfs/capability/w6/wave6_security.hpp>
#include <harnessfs/format/w6/hfgp_v21.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::capability;
using namespace harnessfs::capability::w6;

#define HFS_CHECK(cond)                                                                         \
  do {                                                                                          \
    if (!(cond)) {                                                                              \
      std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << " " << #cond << "\n";  \
      std::abort();                                                                             \
    }                                                                                           \
  } while (false)

Uuid make_uuid(std::uint8_t tag, std::uint64_t seq = 1ULL) {
  Uuid u{};
  u[0] = tag;
  for (unsigned i = 0; i < 8U; ++i) u[8U + i] = static_cast<Byte>((seq >> (i * 8U)) & 0xFFU);
  return u;
}

Digest256 make_digest(std::string_view label, std::uint64_t seq = 1ULL) {
  platform::crypto::Blake3Hasher h;
  h.update("SEC010-TEST-DIGEST");
  h.update(label);
  h.update_le64(seq);
  return h.finalize();
}

struct RoleKeyMaterial {
  platform::crypto::Ed25519KeyPair kp;
  ScopedKeyDescriptor desc;
};

RoleKeyMaterial make_role_key(std::uint8_t seed_base, KeyRole role, const AuthorityScope& scope,
                              KeyEpoch key_epoch = 1ULL) {
  std::array<Byte, 32> seed{};
  for (std::size_t i = 0; i < 32U; ++i) seed[i] = static_cast<Byte>(seed_base + i * 3U + 1U);
  auto kp = platform::crypto::ed25519_from_seed(seed);
  HFS_CHECK(kp.has_value());
  RoleKeyMaterial out;
  out.kp = std::move(kp.value());
  out.desc.key_id = make_digest("key-id", (static_cast<std::uint64_t>(seed_base) << 8U) |
                                              static_cast<std::uint8_t>(role));
  out.desc.role = role;
  out.desc.key_epoch = key_epoch;
  out.desc.public_key = out.kp.public_key;
  out.desc.scope = scope;
  return out;
}

void test_strict_5way_key_role_isolation() {
  const AuthorityScope scope{make_uuid(0x10, 1), make_uuid(0x20, 1), make_digest("scope-a", 1), 5ULL};
  const std::array<KeyRole, 5> all_roles{
      KeyRole::consensus_voter, KeyRole::capability_issuer, KeyRole::node_receipt,
      KeyRole::mtls_transport, KeyRole::developer_ci};

  for (std::size_t i = 0; i < all_roles.size(); ++i) {
    HFS_CHECK(!role_signing_domain_tag(all_roles[i]).empty());
    for (std::size_t j = i + 1U; j < all_roles.size(); ++j)
      HFS_CHECK(role_signing_domain_tag(all_roles[i]) != role_signing_domain_tag(all_roles[j]));
  }

  Wave6SecurityEngine eng;
  std::vector<RoleKeyMaterial> keys;
  for (std::size_t i = 0; i < all_roles.size(); ++i) {
    keys.push_back(make_role_key(static_cast<std::uint8_t>(0x10U + i * 17U), all_roles[i], scope));
    HFS_CHECK(eng.register_key_role(keys.back().desc).ok());
  }

  const std::array<Byte, 12> sample_msg{'w', '6', '-', 'r', 'o', 'l', 'e', '-', 't', 'e', 's', 't'};
  for (std::size_t i = 0; i < all_roles.size(); ++i) {
    HFS_CHECK(eng.verify_key_role_isolation(keys[i].desc.key_id, all_roles[i], scope).ok());
    auto sig = eng.sign_role_bound_attestation(keys[i].desc.key_id, all_roles[i], scope,
                                               keys[i].kp.seed.view(), sample_msg);
    HFS_CHECK(sig.has_value());
    HFS_CHECK(eng.verify_role_bound_attestation(keys[i].desc.key_id, all_roles[i], scope,
                                                sample_msg, sig.value())
                  .ok());

    for (std::size_t j = 0; j < all_roles.size(); ++j) {
      if (i == j) continue;
      // 1. Public-key reuse under a different key_id & role MUST fail key_role_violation.
      ScopedKeyDescriptor reuse_pk = keys[i].desc;
      reuse_pk.key_id = make_digest("reused-pk", i * 100U + j);
      reuse_pk.role = all_roles[j];
      HFS_CHECK(eng.register_key_role(reuse_pk).error().code == PortErrc::key_role_violation);

      // 2. Same key_id re-registered under a different role MUST fail key_role_violation.
      ScopedKeyDescriptor reuse_id = keys[i].desc;
      reuse_id.role = all_roles[j];
      HFS_CHECK(eng.register_key_role(reuse_id).error().code == PortErrc::key_role_violation);

      // 3. Role isolation check & cross-role attestation verification MUST fail key_role_violation.
      HFS_CHECK(eng.verify_key_role_isolation(keys[i].desc.key_id, all_roles[j], scope).error().code ==
                PortErrc::key_role_violation);
      HFS_CHECK(eng.verify_role_bound_attestation(keys[i].desc.key_id, all_roles[j], scope,
                                                  sample_msg, sig.value())
                    .error()
                    .code == PortErrc::key_role_violation);
    }
  }
}

void test_zero_trust_quorum_cert_v21_recomputation() {
  const AuthorityScope scope_a{make_uuid(0x11, 1), make_uuid(0x21, 1), make_digest("qc-scope", 1), 10ULL};
  const AuthorityScope scope_b{scope_a.cluster_uuid, make_uuid(0x22, 2), scope_a.authority_scope_id, 10ULL};
  Wave6SecurityEngine eng;

  std::vector<RoleKeyMaterial> voters;
  for (std::size_t i = 0; i < 6U; ++i) {
    voters.push_back(make_role_key(static_cast<std::uint8_t>(0x40U + i * 7U), KeyRole::consensus_voter, scope_a, 2ULL));
    HFS_CHECK(eng.register_key_role(voters.back().desc).ok());
  }
  const auto wrong_role_key = make_role_key(0x99U, KeyRole::node_receipt, scope_a, 2ULL);
  HFS_CHECK(eng.register_key_role(wrong_role_key.desc).ok());

  // Certified old (nodes 1, 2, 3) and new (nodes 2, 3, 4, 5, 6) voter configs.
  format::ResolvedVoterConfig old_cfg{};
  for (std::uint64_t id = 1; id <= 3; ++id)
    old_cfg.voters.push_back({id, 2ULL, voters[id - 1].kp.public_key, false});
  old_cfg.config_digest = compute_certified_voter_config_digest_v22(scope_a, 4ULL, old_cfg.voters).value();

  format::ResolvedVoterConfig new_cfg{};
  for (std::uint64_t id = 2; id <= 6; ++id)
    new_cfg.voters.push_back({id, 2ULL, voters[id - 1].kp.public_key, false});
  new_cfg.config_digest = compute_certified_voter_config_digest_v22(scope_a, 5ULL, new_cfg.voters).value();

  const Digest256 target = format::w6::compute_qc_target_hfpt_cutover_v22(
      make_digest("hfpt-plan", 1), 900ULL, make_digest("manifest", 1));

  // Build valid joint-consensus QuorumCertV21 (200 B + 81*4): signers {1(old), 2(old|new), 4(new), 5(new)}.
  format::QuorumCertV21 qc{};
  qc.cert_kind = format::QuorumCertKind::cft_joint_old_new;
  qc.purpose_tag = format::QuorumPurposeTag::hfpt_cutover;
  qc.old_quorum_min = 2U;
  qc.new_quorum_min = 3U;
  qc.cluster_uuid = scope_a.cluster_uuid;
  qc.cell_uuid = scope_a.cell_uuid;
  qc.authority_scope_id = scope_a.authority_scope_id;
  qc.authority_epoch = scope_a.authority_epoch;
  qc.raft_term = 7ULL;
  qc.committed_index = 420ULL;
  qc.config_epoch = 5ULL;
  qc.old_config_digest = old_cfg.config_digest;
  qc.new_config_digest = new_cfg.config_digest;
  qc.target_digest = target;

  auto add_sig = [&](format::QuorumCertV21& c, std::uint64_t nid, std::uint8_t mask) {
    auto e = format::sign_quorum_cert_entry(c, nid, 2ULL, mask, voters[nid - 1].kp.seed.view());
    HFS_CHECK(e.has_value());
    c.signers.push_back(e.value());
  };
  add_sig(qc, 1ULL, format::kQuorumRoleOld);
  add_sig(qc, 2ULL, format::kQuorumRoleOld | format::kQuorumRoleNew);
  add_sig(qc, 4ULL, format::kQuorumRoleNew);
  add_sig(qc, 5ULL, format::kQuorumRoleNew);

  const auto wire_qc = format::encode_quorum_cert_v21(qc, format::w6::kFullV22Mask);
  HFS_CHECK(wire_qc.has_value() && wire_qc.value().size() == 200U + 81U * 4U);

  QuorumCertVerifyInput in{qc, old_cfg, new_cfg, target, format::w6::kFullV22Mask};
  HFS_CHECK(eng.verify_scoped_quorum_cert_v21(in, scope_a, format::QuorumPurposeTag::hfpt_cutover, 7ULL).ok());

  // 1. Self-declared threshold downgrade attack: old_quorum_min=1 with only 1 old voter signature!
  {
    auto bad = in;
    bad.cert.old_quorum_min = 1U;
    bad.cert.signers.clear();
    add_sig(bad.cert, 2ULL, format::kQuorumRoleOld | format::kQuorumRoleNew);
    add_sig(bad.cert, 4ULL, format::kQuorumRoleNew);
    add_sig(bad.cert, 5ULL, format::kQuorumRoleNew);
    HFS_CHECK(eng.verify_quorum_cert_v21(bad).error().code == PortErrc::quorum_unavailable);
  }
  // 2. Joint-consensus partial quorum attack: old has 2/3, new only has 2/5 with forged new_quorum_min=2!
  {
    auto bad = in;
    bad.cert.new_quorum_min = 2U;
    bad.cert.signers.pop_back();  // remove node 5 -> new only has nodes 2 and 4 (2 < 3)
    HFS_CHECK(eng.verify_quorum_cert_v21(bad).error().code == PortErrc::quorum_unavailable);
  }
  // 3. Duplicate voter node_id or duplicate voter public_key inside voter config!
  {
    auto dup_id = in;
    dup_id.old_config.voters[2].node_id = 1ULL;
    HFS_CHECK(eng.verify_quorum_cert_v21(dup_id).error().code == PortErrc::conflict);

    auto dup_pk = in;
    dup_pk.old_config.voters[2].public_key = dup_pk.old_config.voters[0].public_key;
    HFS_CHECK(eng.verify_quorum_cert_v21(dup_pk).error().code == PortErrc::conflict);
  }
  // 4. Cross-role key placed in voter config (node_receipt key masquerading as consensus_voter)!
  {
    auto role_bad = in;
    role_bad.old_config.voters[2].public_key = wrong_role_key.kp.public_key;
    HFS_CHECK(eng.verify_quorum_cert_v21(role_bad).error().code == PortErrc::key_role_violation);
  }
  // 5. Forged config_role_mask (node 1 claiming both old & new membership)!
  {
    auto mask_bad = in;
    mask_bad.cert.signers[0] = format::sign_quorum_cert_entry(
                                   mask_bad.cert, 1ULL, 2ULL,
                                   format::kQuorumRoleOld | format::kQuorumRoleNew,
                                   voters[0].kp.seed.view())
                                   .value();
    HFS_CHECK(!eng.verify_quorum_cert_v21(mask_bad).ok());
  }
  // 6. Purpose, cross-cell, stale-epoch, stale-term, target_digest & revocation rejections!
  HFS_CHECK(eng.verify_scoped_quorum_cert_v21(in, scope_a, format::QuorumPurposeTag::federation_move, 7ULL)
                .error().code == PortErrc::permission_denied);
  HFS_CHECK(eng.verify_scoped_quorum_cert_v21(in, scope_b, format::QuorumPurposeTag::hfpt_cutover, 7ULL)
                .error().code == PortErrc::permission_denied);
  AuthorityScope future_scope = scope_a;
  future_scope.authority_epoch = 11ULL;
  HFS_CHECK(eng.verify_scoped_quorum_cert_v21(in, future_scope, format::QuorumPurposeTag::hfpt_cutover, 7ULL)
                .error().code == PortErrc::stale_epoch);
  HFS_CHECK(eng.verify_scoped_quorum_cert_v21(in, scope_a, format::QuorumPurposeTag::hfpt_cutover, 8ULL)
                .error().code == PortErrc::stale_term);

  HFS_CHECK(eng.revoke_issuer(voters[1].desc.key_id, 10ULL).ok());
  HFS_CHECK(eng.verify_quorum_cert_v21(in).error().code == PortErrc::revoked_key);
}

void test_hfwr_v22_receipt_transplant_and_complete_stripe() {
  const AuthorityScope scope{make_uuid(0x31, 1), make_uuid(0x41, 1), make_digest("raid-scope", 1), 8ULL};
  Wave6SecurityEngine verifier_eng;

  // 4x4 2D Product RAID-6 geometry (N_c = 16 positions).
  format::w6::ProductRaidGeometryV22 geom{};
  geom.required_features = format::w6::kProductSwitchMask;
  geom.dimensions = 2U;
  geom.axis_bits = {2U, 2U, 0U, 0U, 0U, 0U};
  geom.axis_parity = {2U, 2U, 0U, 0U, 0U, 0U};
  const auto gm = format::w6::compute_product_geometry_metrics(geom).value();
  geom.data_positions = gm.data_positions;
  geom.total_positions = gm.total_positions;
  HFS_CHECK(verifier_eng.register_product_geometry(geom).ok());
  const Digest256 gid = format::w6::compute_hfpr_geometry_id(geom).value();

  format::w6::ProductStripeLayoutV22 layout{};
  layout.required_features = format::w6::kProductSwitchMask;
  layout.cluster_uuid = scope.cluster_uuid;
  layout.authority_scope_id = scope.authority_scope_id;
  layout.cell_uuid = scope.cell_uuid;
  layout.container_kind = format::w6::HfpxContainerKind::single_object;
  layout.object_or_container_id = make_digest("extent-obj", 1);
  layout.object_generation = 3ULL;
  layout.stripe_index = 0ULL;
  layout.logical_offset = 0ULL;
  layout.logical_bytes = 4ULL * 65536ULL;
  layout.authority_epoch = scope.authority_epoch;
  layout.allocation_gen = 1ULL;
  layout.layout_epoch = 4ULL;
  layout.placement_epoch = 9ULL;
  layout.geometry_id = gid;
  layout.logical_content_digest = make_digest("content", 1);
  layout.shard_merkle_root = make_digest("shard-merkle", 1);
  layout.placement_root = make_digest("place-root", 1);
  layout.membership_root = make_digest("member-root", 1);
  const Digest256 ldigest = format::w6::compute_hfpx_layout_digest(layout).value();

  std::vector<RoleKeyMaterial> node_keys;
  std::vector<format::w6::ProductWriteReceiptV22> receipts;
  for (std::uint32_t flat = 0; flat < 16U; ++flat) {
    auto nk = make_role_key(static_cast<std::uint8_t>(0x60U + flat * 5U), KeyRole::node_receipt, scope, 3ULL);
    const Uuid dev_inc = make_uuid(0xD0, flat + 1ULL);
    const std::uint64_t nid = 100ULL + flat;
    HFS_CHECK(verifier_eng.register_node_receipt_signer({nk.desc, nid, dev_inc}).ok());

    Wave6SecurityEngine node_signer;
    platform::crypto::FixedSecret<32> seed_copy;
    std::copy(nk.kp.seed.view().begin(), nk.kp.seed.view().end(), seed_copy.mutable_view().begin());
    HFS_CHECK(node_signer.configure_local_product_receipt_signer({nk.desc, nid, dev_inc}, std::move(seed_copy)).ok());

    format::w6::ProductWriteReceiptV22 unsigned_r{};
    unsigned_r.required_features = format::w6::kProductSwitchMask;
    unsigned_r.cluster_uuid = scope.cluster_uuid;
    unsigned_r.authority_scope_id = scope.authority_scope_id;
    unsigned_r.cell_uuid = scope.cell_uuid;
    unsigned_r.layout_digest = ldigest;
    unsigned_r.placement_epoch = layout.placement_epoch;
    unsigned_r.flat_index = flat;
    unsigned_r.axis_coordinates = {static_cast<std::uint16_t>(flat % 4U),
                                   static_cast<std::uint16_t>(flat / 4U), 0U, 0U, 0U, 0U};
    unsigned_r.shard_bytes = geom.shard_bytes;
    unsigned_r.shard_leaf_digest = make_digest("shard-leaf", flat);
    unsigned_r.device_incarnation = dev_inc;
    unsigned_r.signer_node_id = nid;
    unsigned_r.signer_key_epoch = 3ULL;

    auto sr = node_signer.sign_product_write_receipt_v22(unsigned_r);
    HFS_CHECK(sr.has_value());
    const auto wire = format::w6::encode_hfwr_v22(sr.value());
    HFS_CHECK(wire.has_value() && wire.value().size() == format::w6::kHfwrV22FrameSize);
    receipts.push_back(sr.value());
    node_keys.push_back(std::move(nk));
  }

  HFS_CHECK(verifier_eng.verify_complete_stripe_receipts_v22(receipts, layout, geom).ok());
  HFS_CHECK(verifier_eng.verify_product_write_receipt_slot_v22(
                            receipts[5], layout, 5U, make_digest("shard-leaf", 5U))
                .ok());

  // 1. HFPT transition transplant attacks: allocation_gen, authority_epoch,
  //    layout_epoch, placement_epoch, extent_id, cross-cell, and shard_slot!
  {
    auto after_append_q = layout;
    after_append_q.allocation_gen = 2ULL;  // HFPT APPEND_Q / RESTRIPE bumps allocation_gen
    HFS_CHECK(!verifier_eng.verify_product_write_receipt_v22(receipts[0], after_append_q).ok());

    auto after_epoch_bump = layout;
    after_epoch_bump.authority_epoch = 9ULL;
    HFS_CHECK(!verifier_eng.verify_product_write_receipt_v22(receipts[0], after_epoch_bump).ok());

    auto other_extent = layout;
    other_extent.object_or_container_id = make_digest("extent-obj", 2);
    HFS_CHECK(!verifier_eng.verify_product_write_receipt_v22(receipts[0], other_extent).ok());

    auto other_cell = layout;
    other_cell.cell_uuid = make_uuid(0x42, 99);
    HFS_CHECK(verifier_eng.verify_product_write_receipt_v22(receipts[0], other_cell).error().code ==
              PortErrc::permission_denied);

    // Intra-stripe shard_slot swap (receipt for slot 0 presented for slot 1)!
    HFS_CHECK(verifier_eng.verify_product_write_receipt_slot_v22(
                              receipts[0], layout, 1U, receipts[0].shard_leaf_digest)
                  .error().code == PortErrc::permission_denied);
  }

  // 2. Degraded (< 16) publication & duplicate slot rejection (V22-GRILL-R2-13).
  {
    std::vector<format::w6::ProductWriteReceiptV22> degraded(receipts.begin(), receipts.begin() + 15);
    HFS_CHECK(verifier_eng.verify_complete_stripe_receipts_v22(degraded, layout, geom).error().code ==
              PortErrc::insufficient_shards);

    auto dup_slot = receipts;
    dup_slot[15] = dup_slot[0];
    HFS_CHECK(verifier_eng.verify_complete_stripe_receipts_v22(dup_slot, layout, geom).error().code ==
              PortErrc::conflict);
  }

  // 3. Cross-role signing attempt (consensus_voter signing an HFWR v2.2 receipt)!
  {
    const auto voter_k = make_role_key(0xEEU, KeyRole::consensus_voter, scope, 3ULL);
    HFS_CHECK(verifier_eng.register_key_role(voter_k.desc).ok());
    auto fake_r = receipts[0];
    fake_r.signer_node_id = 9999ULL;
    fake_r = format::w6::sign_hfwr_v22(fake_r, voter_k.kp.seed.view()).value();
    HFS_CHECK(verifier_eng.verify_product_write_receipt_v22(fake_r, layout).error().code ==
              PortErrc::key_role_violation);
  }

  // 4. Staleepoch fence & revoked storage-node signer key!
  {
    AuthorityScope bumped = scope;
    bumped.authority_epoch = 9ULL;
    HFS_CHECK(verifier_eng.advance_authority_epoch(bumped).ok());
    HFS_CHECK(verifier_eng.verify_product_write_receipt_v22(receipts[0], layout).error().code ==
              PortErrc::stale_epoch);
  }
  {
    Wave6SecurityEngine rev_eng;
    HFS_CHECK(rev_eng.register_product_geometry(geom).ok());
    HFS_CHECK(rev_eng.register_node_receipt_signer({node_keys[0].desc, 100ULL, make_uuid(0xD0, 1)}).ok());
    HFS_CHECK(rev_eng.verify_product_write_receipt_v22(receipts[0], layout).ok());
    HFS_CHECK(rev_eng.revoke_issuer(node_keys[0].desc.key_id, 8ULL).ok());
    HFS_CHECK(rev_eng.verify_product_write_receipt_v22(receipts[0], layout).error().code ==
              PortErrc::revoked_key);
  }
}

void test_scoped_capabilities_sessions_ci_leases_hfev_and_handles() {
  const Uuid cluster = make_uuid(0x51, 1);
  const AuthorityScope scope_cell_a{cluster, make_uuid(0x52, 1), make_digest("ns-scope", 1), 4ULL};
  const AuthorityScope scope_cell_b{cluster, make_uuid(0x53, 2), scope_cell_a.authority_scope_id, 4ULL};

  const auto wal_dir = std::filesystem::temp_directory_path() / "hfs_sec010_wal_test";
  std::filesystem::remove_all(wal_dir);
  auto eng_res = Wave6SecurityEngine::open_with_wal(wal_dir);
  HFS_CHECK(eng_res.has_value());
  auto& eng = *eng_res.value();

  std::array<Byte, 32> master_key{};
  for (std::size_t i = 0; i < 32U; ++i) master_key[i] = static_cast<Byte>(0xA1U + i);
  HFS_CHECK(eng.initialize_handle_keyring(cluster, 1ULL, master_key).ok());

  // 1. Cell/Epoch-Bound Capability Tokens & Scoped Session Fencing.
  auto issuer_a = make_role_key(0x21U, KeyRole::capability_issuer, scope_cell_a, 1ULL);
  auto issuer_b = make_role_key(0x35U, KeyRole::capability_issuer, scope_cell_b, 1ULL);
  HFS_CHECK(eng.register_key_role(issuer_a.desc).ok());
  HFS_CHECK(eng.register_key_role(issuer_b.desc).ok());

  auto sm_res = session::StateMachine::create({}, 3ULL, 1000ULL);
  HFS_CHECK(static_cast<bool>(sm_res));
  auto& sm = sm_res.value;
  const Uuid principal_a = make_uuid(0x71, 1), principal_b = make_uuid(0x72, 2);
  session::ClientId cid_a{principal_a}, cid_b{principal_b};
  const auto sess_a = sm.open_session(cid_a, 1200ULL, 1ULL).value;
  const auto sess_b = sm.open_session(cid_b, 1200ULL, 2ULL).value;
  HFS_CHECK(eng.bind_scoped_session(scope_cell_a, principal_a, sm, sess_a, 3ULL, 1010ULL).ok());
  HFS_CHECK(eng.bind_scoped_session(scope_cell_b, principal_b, sm, sess_b, 3ULL, 1010ULL).ok());

  auto tok_issuer_a = token::Issuer::from_seed(
                          issuer_a.desc.key_id, issuer_a.kp.seed.view(), 1ULL, scope_cell_a)
                          .value();
  auto tok_issuer_b = token::Issuer::from_seed(
                          issuer_b.desc.key_id, issuer_b.kp.seed.view(), 1ULL, scope_cell_b)
                          .value();

  auto make_grant = [&](const Uuid& princ, const session::SessionToken& st,
                        const AuthorityScope& sc, std::uint8_t tid) {
    token::Grant g{};
    g.cluster = cluster;
    g.principal = princ;
    g.object = make_digest("file-obj", tid);
    g.operation = token::Operation::mutate_file;
    g.term = 3ULL;
    g.session = st;
    g.not_before_unix_seconds = 1005ULL;
    g.expires_at_unix_seconds = 1065ULL;
    g.token_id = make_uuid(0xE0, tid);
    g.scope = sc;
    g.key_epoch = 1ULL;
    g.target_ino = 500ULL + tid;
    return g;
  };

  const auto enc_a1 = tok_issuer_a.issue(make_grant(principal_a, sess_a, scope_cell_a, 1U)).value();
  const auto enc_a2 = tok_issuer_a.issue(make_grant(principal_a, sess_a, scope_cell_a, 2U)).value();
  const auto enc_b1 = tok_issuer_b.issue(make_grant(principal_b, sess_b, scope_cell_b, 3U)).value();
  const std::span<const Byte> span_a1{reinterpret_cast<const Byte*>(enc_a1.data()), enc_a1.size()};
  const std::span<const Byte> span_a2{reinterpret_cast<const Byte*>(enc_a2.data()), enc_a2.size()};
  const std::span<const Byte> span_b1{reinterpret_cast<const Byte*>(enc_b1.data()), enc_b1.size()};

  // Cross-cell token replay (Cell A token presented at Cell B) -> denied!
  HFS_CHECK(eng.verify_capability(span_a1, 1015ULL, scope_cell_b).error().code == PortErrc::permission_denied);

  // Valid Cell A session action succeeds once, and immediate replay fails replay_detected!
  HFS_CHECK(eng.authorize_scoped_session_action(span_a1, sm, sess_a, 3ULL, 1015ULL, scope_cell_a,
                                                CapabilityOperation::write_data)
                .ok());
  HFS_CHECK(eng.authorize_scoped_session_action(span_a1, sm, sess_a, 3ULL, 1015ULL, scope_cell_a,
                                                CapabilityOperation::write_data)
                .error().code == PortErrc::replay_detected);

  // Advancing authority_epoch in Cell A fences Cell A session & stale tokens,
  // while leaving orthogonal Cell B session completely active!
  AuthorityScope scope_cell_a_ep5 = scope_cell_a;
  scope_cell_a_ep5.authority_epoch = 5ULL;
  HFS_CHECK(eng.advance_authority_epoch(scope_cell_a_ep5).ok());
  HFS_CHECK(eng.authorize_scoped_session_action(span_a2, sm, sess_a, 3ULL, 1015ULL, scope_cell_a_ep5,
                                                CapabilityOperation::write_data)
                .error().code == PortErrc::stale_epoch);
  HFS_CHECK(eng.authorize_scoped_session_action(span_b1, sm, sess_b, 3ULL, 1015ULL, scope_cell_b,
                                                CapabilityOperation::write_data)
                .ok());

  // 2. CI Runner Lease + HFEV v2.1 (Ed25519 sig_alg=1 & SSHSIG sig_alg=2 & alg swap & replay).
  auto ci_issuer = make_role_key(0x77U, KeyRole::capability_issuer, scope_cell_a_ep5, 2ULL);
  auto ci_runner = make_role_key(0x88U, KeyRole::developer_ci, scope_cell_a_ep5, 2ULL);
  platform::crypto::FixedSecret<32> ci_issuer_seed;
  std::copy(ci_issuer.kp.seed.view().begin(), ci_issuer.kp.seed.view().end(),
            ci_issuer_seed.mutable_view().begin());
  HFS_CHECK(eng.configure_local_ci_lease_issuer(ci_issuer.desc, std::move(ci_issuer_seed)).ok());
  HFS_CHECK(eng.register_key_role(ci_runner.desc).ok());

  CiRunnerLeaseGrantV22 lease_grant{};
  lease_grant.scope = scope_cell_a_ep5;
  lease_grant.repository_id = make_uuid(0xB1, 1);
  lease_grant.job_id = make_uuid(0xB2, 1);
  lease_grant.attempt = 1U;
  lease_grant.candidate_commit = make_digest("cand-commit", 1);
  lease_grant.candidate_tree = make_digest("cand-tree", 1);
  lease_grant.pipeline_digest = make_digest("pipeline", 1);
  lease_grant.policy_root = make_digest("policy-root", 1);
  lease_grant.train_gen = 9ULL;
  lease_grant.lease_id = make_uuid(0xB3, 1);
  lease_grant.runner_actor_key_id = ci_runner.desc.key_id;
  lease_grant.issued_at_s = 1010ULL;
  lease_grant.expires_at_s = 1310ULL;

  const auto lease_tok = eng.issue_ci_runner_lease_v22(lease_grant);
  HFS_CHECK(lease_tok.has_value());
  HFS_CHECK(eng.verify_ci_runner_lease_v22(lease_tok.value(), scope_cell_a_ep5, 1020ULL).ok());

  format::w6::HfevCheckCompletedPayload check_payload{
      lease_grant.job_id, lease_grant.attempt, lease_grant.candidate_commit,
      lease_grant.candidate_tree, lease_grant.pipeline_digest, lease_grant.train_gen,
      lease_grant.lease_id, 0, make_digest("artifacts", 1)};
  const Bytes raw_check = format::w6::encode_hfev_payload(check_payload).value();

  format::w6::CollabEventUnsignedV21 ev_body{};
  ev_body.event_kind = format::w6::HfevEventKind::check_completed;
  ev_body.schema_version = 2U;
  ev_body.origin_cluster_uuid = cluster;
  ev_body.repository_id = lease_grant.repository_id;
  ev_body.authority_scope = scope_cell_a_ep5.authority_scope_id;
  ev_body.authority_epoch = scope_cell_a_ep5.authority_epoch;
  ev_body.stream_id = make_digest("mr-stream", 1);
  ev_body.stream_sequence = 0ULL;
  ev_body.actor_key_id = ci_runner.desc.key_id;
  ev_body.actor_key_epoch = 2ULL;
  ev_body.payload_digest = format::w6::compute_hfev_payload_digest_v21(
      format::w6::HfevEventKind::check_completed, raw_check);
  ev_body.policy_root = lease_grant.policy_root;
  ev_body.issued_ns = 1020000000000ULL;

  const auto ev_ed = format::w6::sign_hfev_ed25519_v21(ev_body, ci_runner.kp.seed.view()).value();
  const auto ev_ssh = sign_hfev_sshsig_v21(ev_body, ci_runner.kp.seed.view()).value();
  HFS_CHECK(eng.verify_scoped_collab_event_v21(ev_ed, scope_cell_a_ep5).ok());
  HFS_CHECK(eng.verify_scoped_collab_event_v21(ev_ssh, scope_cell_a_ep5).ok());

  // Algorithm-swap attack (G-13: sig_alg swapped 1 -> 2) MUST fail!
  auto swapped = ev_ed;
  swapped.sig_alg = format::w6::HfevSigAlg::ssh_ed25519_sshsig;
  HFS_CHECK(!eng.verify_collab_event_v21(swapped).ok());

  // Signing HFEV with capability_issuer key instead of developer_ci MUST fail key_role_violation!
  auto wrong_role_ev_body = ev_body;
  wrong_role_ev_body.actor_key_id = ci_issuer.desc.key_id;
  const auto wrong_role_ev =
      format::w6::sign_hfev_ed25519_v21(wrong_role_ev_body, ci_issuer.kp.seed.view()).value();
  HFS_CHECK(eng.verify_collab_event_v21(wrong_role_ev).error().code == PortErrc::key_role_violation);

  // Atomic consumption of CI runner lease: 1st succeeds, 2nd fails replay_detected!
  HFS_CHECK(eng.verify_and_consume_ci_check_completed_v22(
                   lease_tok.value(), ev_ssh, raw_check, scope_cell_a_ep5, 1025ULL)
                .ok());
  HFS_CHECK(eng.verify_and_consume_ci_check_completed_v22(
                   lease_tok.value(), ev_ed, raw_check, scope_cell_a_ep5, 1025ULL)
                .error().code == PortErrc::replay_detected);

  // Revoking developer_ci key immediately blocks future HFEV events!
  HFS_CHECK(eng.revoke_issuer(ci_runner.desc.key_id, 5ULL).ok());
  HFS_CHECK(eng.verify_collab_event_v21(ev_ed).error().code == PortErrc::revoked_key);

  // 3. Wave-6 Scoped EncodedHandle ("HFS-FH-v2.2") & Cross-Incarnation Monotonic Gen (V22-GRILL-R2-36).
  constexpr InodeId kOverlayIno = (1ULL << 62U) | 42ULL;
  const std::uint64_t g1 = eng.allocate_next_exposed_generation(kOverlayIno).value();
  HFS_CHECK(g1 == 1ULL);
  // allocate_next_exposed_generation already advanced max_minted_gen=1; verify
  // direct mint on a fresh inode 9001 across incarnations 1 -> 2 + persistence!
  constexpr InodeId kSlotIno = (1ULL << 62U) | 9001ULL;
  const auto fh_inc1 = eng.mint_scoped_file_handle_v22(scope_cell_a_ep5, kSlotIno, 1ULL);
  HFS_CHECK(fh_inc1.has_value());
  HFS_CHECK(eng.verify_scoped_file_handle_v22(scope_cell_a_ep5, fh_inc1.value()).has_value());

  // Cross-cell & stale-epoch handle verification rejected!
  AuthorityScope cell_b_ep5 = scope_cell_b;
  cell_b_ep5.authority_epoch = 5ULL;
  HFS_CHECK(!eng.verify_scoped_file_handle_v22(cell_b_ep5, fh_inc1.value()).has_value());

  // Slot recycled: non-monotonic remint at gen=1 MUST fail conflict!
  HFS_CHECK(eng.mint_scoped_file_handle_v22(scope_cell_a_ep5, kSlotIno, 1ULL).error().code ==
            PortErrc::conflict);
  // UINT64_MAX overflow rejected with no_space!
  HFS_CHECK(eng.mint_scoped_file_handle_v22(
                   scope_cell_a_ep5, kSlotIno, std::numeric_limits<std::uint64_t>::max())
                .error().code == PortErrc::no_space);

  // Minting incarnation 2 succeeds AND fences ABA handle from incarnation 1!
  const auto fh_inc2 = eng.mint_scoped_file_handle_v22(scope_cell_a_ep5, kSlotIno, 2ULL);
  HFS_CHECK(fh_inc2.has_value());
  HFS_CHECK(eng.verify_scoped_file_handle_v22(scope_cell_a_ep5, fh_inc2.value()).has_value());
  HFS_CHECK(eng.verify_scoped_file_handle_v22(scope_cell_a_ep5, fh_inc1.value()).error().code ==
            PortErrc::stale_epoch);

  // Export cf_cluster_security snapshot & restore into a restarted engine:
  // revocations, epoch fences, and kSlotIno gen=2 ABA protection all survive!
  const auto snap_bytes = eng.export_cluster_security_snapshot(cluster, 777ULL);
  HFS_CHECK(snap_bytes.has_value());

  auto restarted_port = make_wave6_capability_auth_port();
  auto* restarted = dynamic_cast<Wave6SecurityEngine*>(restarted_port.get());
  HFS_CHECK(restarted != nullptr);
  HFS_CHECK(restarted->initialize_handle_keyring(cluster, 1ULL, master_key).ok());
  HFS_CHECK(restarted->restore_cluster_security_snapshot(snap_bytes.value()).ok());

  HFS_CHECK(restarted->verify_collab_event_v21(ev_ed).error().code == PortErrc::revoked_key);
  HFS_CHECK(restarted->verify_scoped_file_handle_v22(scope_cell_a_ep5, fh_inc2.value()).has_value());
  HFS_CHECK(restarted->verify_scoped_file_handle_v22(scope_cell_a_ep5, fh_inc1.value()).error().code ==
            PortErrc::stale_epoch);
  HFS_CHECK(restarted->mint_scoped_file_handle_v22(scope_cell_a_ep5, kSlotIno, 2ULL).error().code ==
            PortErrc::conflict);

  std::filesystem::remove_all(wal_dir);
}

void test_concurrent_tsan_security_workload() {
  const Uuid cluster = make_uuid(0xC1, 1);
  const AuthorityScope scope{cluster, make_uuid(0xC2, 1), make_digest("tsan-scope", 1), 3ULL};
  Wave6SecurityEngine eng;

  std::array<Byte, 32> mk{};
  for (std::size_t i = 0; i < 32U; ++i) mk[i] = static_cast<Byte>(0x55U + i);
  HFS_CHECK(eng.initialize_handle_keyring(cluster, 1ULL, mk).ok());

  auto issuer = make_role_key(0xAAU, KeyRole::capability_issuer, scope, 1ULL);
  HFS_CHECK(eng.register_key_role(issuer.desc).ok());

  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < 48; ++i) {
        const InodeId ino = 10000ULL + static_cast<InodeId>(t * 100 + i);
        const auto gen = eng.allocate_next_exposed_generation(ino);
        HFS_CHECK(gen.has_value());
        const auto fh = eng.mint_scoped_file_handle_v22(scope, ino, gen.value() + 1ULL);
        HFS_CHECK(fh.has_value());
        HFS_CHECK(eng.verify_scoped_file_handle_v22(scope, fh.value()).has_value());
        HFS_CHECK(eng.verify_key_role_isolation(issuer.desc.key_id, KeyRole::capability_issuer, scope).ok());
      }
    });
  }
  for (auto& th : threads) th.join();
}

}  // namespace

int main() {
  test_strict_5way_key_role_isolation();
  test_zero_trust_quorum_cert_v21_recomputation();
  test_hfwr_v22_receipt_transplant_and_complete_stripe();
  test_scoped_capabilities_sessions_ci_leases_hfev_and_handles();
  test_concurrent_tsan_security_workload();
  std::cout << "SEC-010 Wave-6 Adversarial Security Suite: ALL PASSED\n";
  return 0;
}
