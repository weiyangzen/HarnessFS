#include "harnessfs/capability/authorization/authorization.hpp"

#include "harnessfs/platform/crypto/ed25519.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace authorization = harnessfs::capability::authorization;
namespace token = harnessfs::capability::token;
namespace session = harnessfs::session;
namespace crypto = harnessfs::platform::crypto;
namespace ports = harnessfs::platform::ports;
namespace fmt = harnessfs::format;
namespace ca = harnessfs::security::ca;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

template <class T>
T filled(std::uint8_t value) {
  T result{};
  result.fill(value);
  return result;
}

const token::IssuerId kIssuerId = filled<token::IssuerId>(0x11);

token::AuthorityScope make_scope(std::uint64_t epoch = 1) {
  token::AuthorityScope s{};
  s.cluster_uuid = filled<token::ClusterId>(0x21);
  s.cell_uuid = filled<ports::CellUuid>(0x22);
  s.authority_scope_id = filled<ports::AuthorityScopeId>(0x23);
  s.authority_epoch = epoch;
  return s;
}

token::Grant make_grant(session::SessionToken sess, session::Term term = 7,
                        std::uint8_t tid_tag = 0x61) {
  return {filled<token::ClusterId>(0x21),
          filled<token::PrincipalId>(0x31),
          filled<token::ObjectId>(0x41),
          token::Operation::store_extent,
          term,
          sess,
          1'000,
          1'060,
          filled<token::TokenId>(tid_tag),
          make_scope(1),
          1,
          77};
}

authorization::Request make_request(session::SessionToken sess,
                                    session::Term term = 7) {
  const auto g = make_grant(sess, term);
  return {g.cluster, g.principal, g.object, g.operation, g.term, g.session};
}

void live_session_clock_gate_and_replay_protection() {
  auto sm_res = session::StateMachine::create({8, 1024, 1024}, 7, 1'000);
  REQUIRE(sm_res);
  auto& sm = sm_res.value;

  session::ClientId cid{};
  cid.bytes.fill(0x51);
  const auto opened = sm.open_session(cid, 1'200, 1);
  REQUIRE(opened);
  const auto sess = opened.value;

  const auto issuer =
      token::Issuer::generate(kIssuerId, 1, make_scope(1));
  REQUIRE(issuer);

  token::Verifier verifier;
  REQUIRE(verifier.trust(issuer->trusted_issuer()));

  std::uint64_t server_now = 1'030;
  auto ledger = std::make_shared<token::ReplayLedger>(
      token::ReplayLedgerConfig{16, 5});

  authorization::Gate gate(
      verifier, &sm, [&]() { return server_now; }, ledger, make_scope(1));

  const auto cap = issuer->issue(make_grant(sess, 7, 0x61));
  REQUIRE(cap);

  // First authorized execution succeeds.
  std::uint64_t mutations = 0;
  REQUIRE(gate.authorize_and_apply(*cap, make_request(sess, 7), [&] {
            ++mutations;
          }) == authorization::Decision::allow);
  REQUIRE(mutations == 1);

  // Replay of same token_id is immediately denied by ReplayLedger!
  REQUIRE(gate.authorize_and_apply(*cap, make_request(sess, 7), [&] {
            ++mutations;
          }) == authorization::Decision::deny);
  REQUIRE(mutations == 1);

  // Fresh token_id tests live session expiry, fencing, and term checks.
  const auto cap2 = issuer->issue(make_grant(sess, 7, 0x62));
  REQUIRE(cap2);

  // Server clock past session expiry denies even before advance_time sweep.
  server_now = 1'200;
  REQUIRE(gate.authorize(*cap2, make_request(sess, 7)) ==
          authorization::Decision::deny);
  server_now = 1'030;

  // Mismatched field checks fail closed without consuming replay entry.
  auto bad_req = make_request(sess, 7);
  bad_req.object[0] ^= 1;
  REQUIRE(gate.authorize(*cap2, bad_req) == authorization::Decision::deny);

  // Fence session in live StateMachine -> Gate denies immediately.
  REQUIRE(sm.fence_session(sess, session::FenceReason::administrative, 2));
  REQUIRE(gate.authorize(*cap2, make_request(sess, 7)) ==
          authorization::Decision::deny);

  // New session + term advance -> old term token denied.
  const auto opened2 = sm.open_session(cid, 1'500, 3);
  REQUIRE(opened2);
  REQUIRE(sm.advance_term(8, 4));
  const auto cap_old_term = issuer->issue(make_grant(opened2.value, 7, 0x63));
  REQUIRE(cap_old_term);
  REQUIRE(gate.authorize(*cap_old_term, make_request(opened2.value, 7)) ==
          authorization::Decision::deny);

  const auto cap_new_term = issuer->issue(make_grant(opened2.value, 8, 0x64));
  REQUIRE(cap_new_term);
  REQUIRE(gate.authorize(*cap_new_term, make_request(opened2.value, 8)) ==
          authorization::Decision::allow);

  // Default-constructed Gate (no live session SM) always denies.
  authorization::Gate default_deny;
  REQUIRE(default_deny.authorize(*cap_new_term,
                                 make_request(opened2.value, 8)) ==
          authorization::Decision::deny);
}

void capability_auth_port_5way_key_isolation_receipts_and_qc_v21() {
  const auto dir = std::filesystem::temp_directory_path() /
                   "hfs_sec004_auth_service_wal_test";
  std::filesystem::remove_all(dir);

  const auto scope = make_scope(1);
  auto cap_kp = crypto::ed25519_generate();
  auto receipt_kp = crypto::ed25519_generate();
  auto voter1_kp = crypto::ed25519_generate();
  auto voter2_kp = crypto::ed25519_generate();
  auto voter3_kp = crypto::ed25519_generate();
  auto mtls_kp = crypto::ed25519_generate();
  auto ci_kp = crypto::ed25519_generate();
  REQUIRE(cap_kp && receipt_kp && voter1_kp && voter2_kp && voter3_kp &&
          mtls_kp && ci_kp);

  const auto cap_key_id = filled<ports::Digest256>(0x11);
  const auto receipt_key_id = filled<ports::Digest256>(0x22);
  const auto voter1_id = filled<ports::Digest256>(0x31);
  const auto voter2_id = filled<ports::Digest256>(0x32);
  const auto voter3_id = filled<ports::Digest256>(0x33);
  const auto mtls_id = filled<ports::Digest256>(0x44);
  const auto ci_id = filled<ports::Digest256>(0x55);

  {
    auto svc_res = authorization::CapabilityAuthService::open_with_wal(
        dir, token::Policy{}, token::ReplayLedgerConfig{8, 5});
    REQUIRE(svc_res);
    auto& svc = *svc_res.value();
    ports::CapabilityAuthPort& port = svc;

    // Register all 5 distinct key roles.
    REQUIRE(port.register_key_role({cap_key_id, ports::KeyRole::capability_issuer, 1, cap_kp.value().public_key, scope}).ok());
    REQUIRE(svc.configure_local_receipt_signer({receipt_key_id, ports::KeyRole::node_receipt, 1, receipt_kp.value().public_key, scope}, std::move(receipt_kp.value().seed)).ok());
    REQUIRE(port.register_key_role({voter1_id, ports::KeyRole::consensus_voter, 1, voter1_kp.value().public_key, scope}).ok());
    REQUIRE(port.register_key_role({voter2_id, ports::KeyRole::consensus_voter, 1, voter2_kp.value().public_key, scope}).ok());
    REQUIRE(port.register_key_role({voter3_id, ports::KeyRole::consensus_voter, 1, voter3_kp.value().public_key, scope}).ok());
    REQUIRE(port.register_key_role({mtls_id, ports::KeyRole::mtls_transport, 1, mtls_kp.value().public_key, scope}).ok());
    REQUIRE(port.register_key_role({ci_id, ports::KeyRole::developer_ci, 1, ci_kp.value().public_key, scope}).ok());

    // Strict 5-way isolation: reusing key_id or public_key across roles fails.
    const auto cross1 = port.register_key_role({cap_key_id, ports::KeyRole::node_receipt, 2, cap_kp.value().public_key, scope});
    REQUIRE(!cross1.ok() && cross1.error().code == ports::PortErrc::key_role_violation);
    const auto cross2 = port.register_key_role({filled<ports::Digest256>(0x99), ports::KeyRole::consensus_voter, 1, receipt_kp.value().public_key, scope});
    REQUIRE(!cross2.ok() && cross2.error().code == ports::PortErrc::key_role_violation);

    // HFSR v2 sign_receipt_v2 & verify_receipt_v2 using KeyRole::node_receipt.
    fmt::DurableReceiptV2 unsigned_r{};
    unsigned_r.cluster_uuid = scope.cluster_uuid;
    unsigned_r.object_id = filled<ports::Digest256>(0x71);
    unsigned_r.data_generation = 1; unsigned_r.layout_epoch = 1;
    unsigned_r.storage_node_uuid = filled<ports::Uuid>(0x72);
    unsigned_r.device_uuid = filled<ports::Uuid>(0x73);
    unsigned_r.k = 2; unsigned_r.m = 1; unsigned_r.payload_length = 4096;
    unsigned_r.payload_blake3 = filled<ports::Digest256>(0x74);
    unsigned_r.seal_sequence = 1; unsigned_r.signer_key_epoch = 1;

    const auto signed_r = port.sign_receipt_v2(unsigned_r);
    REQUIRE(signed_r.has_value() && port.verify_receipt_v2(signed_r.value()).ok());
    auto tampered_r = signed_r.value();
    tampered_r.payload_length = 8192;
    REQUIRE(!port.verify_receipt_v2(tampered_r).ok());

    // QuorumCertV21 verification enforces KeyRole::consensus_voter!
    const auto payload_digest = filled<ports::Digest256>(0x88);
    fmt::ResolvedVoterConfig old_cfg{};
    old_cfg.voters = {{1, 1, voter1_kp.value().public_key, false}, {2, 1, voter2_kp.value().public_key, false}, {3, 1, voter3_kp.value().public_key, false}};
    old_cfg.config_digest = filled<ports::Digest256>(0x87);

    fmt::QuorumCertV21 cert{};
    cert.cert_kind = fmt::QuorumCertKind::cft_single;
    cert.purpose_tag = fmt::QuorumPurposeTag::gc_erase_v20;
    cert.cluster_uuid = scope.cluster_uuid; cert.cell_uuid = scope.cell_uuid;
    cert.authority_scope_id = scope.authority_scope_id; cert.authority_epoch = scope.authority_epoch;
    cert.raft_term = 4; cert.committed_index = 12; cert.config_epoch = 1; cert.old_quorum_min = 2;
    cert.old_config_digest = old_cfg.config_digest; cert.target_digest = payload_digest;
    const auto s1 = fmt::sign_quorum_cert_entry(cert, 1, 1, fmt::kQuorumRoleOld, voter1_kp.value().seed.view());
    const auto s2 = fmt::sign_quorum_cert_entry(cert, 2, 1, fmt::kQuorumRoleOld, voter2_kp.value().seed.view());
    REQUIRE(s1 && s2);
    cert.signers = {s1.value(), s2.value()};
    REQUIRE(port.verify_quorum_cert_v21({cert, old_cfg, std::nullopt, payload_digest, fmt::kCommunityV2FullMask}).ok());

    // Substituting a node_receipt key as a voter fails with key_role_violation!
    fmt::ResolvedVoterConfig bad_role_cfg = old_cfg;
    bad_role_cfg.voters[2].public_key = receipt_kp.value().public_key;
    bad_role_cfg.config_digest = filled<ports::Digest256>(0x89);
    cert.old_config_digest = bad_role_cfg.config_digest;
    const auto bad_qc = port.verify_quorum_cert_v21({cert, bad_role_cfg, std::nullopt, payload_digest, fmt::kCommunityV2FullMask});
    REQUIRE(!bad_qc.ok() && bad_qc.error().code == ports::PortErrc::key_role_violation);
    cert.old_config_digest = old_cfg.config_digest;

    // Capability verify + authorize_session_action + HFSC 24 revoke_issuer.
    auto sm_res = session::StateMachine::create({8, 1024, 1024}, 7, 1'000);
    REQUIRE(sm_res);
    session::ClientId cid{};
    cid.bytes.fill(0x51);
    const auto opened = sm_res.value.open_session(cid, 1'200, 1);
    REQUIRE(opened);

    const auto cap_issuer = token::Issuer::create(
        cap_key_id, std::move(cap_kp.value()), 1, scope);
    REQUIRE(cap_issuer);
    const auto tok = cap_issuer->issue(make_grant(opened.value, 7, 0x91));
    REQUIRE(tok);
    const std::span<const ports::Byte> tok_bytes{
        reinterpret_cast<const ports::Byte*>(tok->data()), tok->size()};

    REQUIRE(svc.authorize_session_action(
        tok_bytes, sm_res.value, opened.value, 7, 1'010, scope,
        ports::CapabilityOperation::stage_shard).ok());
    // Replay rejected!
    const auto rep = svc.authorize_session_action(
        tok_bytes, sm_res.value, opened.value, 7, 1'011, scope,
        ports::CapabilityOperation::stage_shard);
    REQUIRE(!rep.ok() && rep.error().code == ports::PortErrc::replay_detected);
    REQUIRE(port.replay_stats().rejected_replays == 1);

    // Regression: stale-term and cross-session / tombstoned-session binding.
    const auto as_span = [](const auto& arr) {
      return std::span<const ports::Byte>{reinterpret_cast<const ports::Byte*>(arr.data()), arr.size()};
    };
    const auto tok_fenced = cap_issuer->issue(make_grant(opened.value, 7, 0x92));
    const auto opened_b = sm_res.value.open_session(cid, 1'300, 2);
    REQUIRE(tok_fenced && opened_b && sm_res.value.advance_term(8, 3));
    const auto cross_sess = svc.authorize_session_action(
        as_span(*tok_fenced), sm_res.value, opened_b.value, 8, 1'010, scope, ports::CapabilityOperation::stage_shard);
    REQUIRE(!cross_sess.ok() && cross_sess.error().code == ports::PortErrc::stale_term);
    const auto tok_b_t7 = cap_issuer->issue(make_grant(opened_b.value, 7, 0x93));
    const auto tok_other_t8 = cap_issuer->issue(make_grant(opened.value, 8, 0x94));
    REQUIRE(tok_b_t7 && tok_other_t8);
    const auto st_term = svc.authorize_session_action(
        as_span(*tok_b_t7), sm_res.value, opened_b.value, 8, 1'010, scope, ports::CapabilityOperation::stage_shard);
    REQUIRE(!st_term.ok() && st_term.error().code == ports::PortErrc::stale_term);
    const auto st_sess = svc.authorize_session_action(
        as_span(*tok_other_t8), sm_res.value, opened_b.value, 8, 1'010, scope, ports::CapabilityOperation::stage_shard);
    REQUIRE(!st_sess.ok() && st_sess.error().code == ports::PortErrc::permission_denied);
    REQUIRE(port.replay_stats().active_entries == 1);

    // Regression: verify_capability rejects invalid Operation (0/10) and zeroed fields.
    auto cap2_kp = crypto::ed25519_generate();
    REQUIRE(cap2_kp);
    const auto cap2_id = filled<ports::Digest256>(0x19);
    REQUIRE(port.register_key_role({cap2_id, ports::KeyRole::capability_issuer, 1, cap2_kp.value().public_key, scope}).ok());
    const auto check_bad_tok = [&](auto mutator) {
      auto buf = *cap_issuer->issue(make_grant(opened_b.value, 8, 0x95));
      for (std::size_t i = 0; i != 32; ++i) buf[80 + i] = std::byte{cap2_id[i]};
      mutator(buf);
      const auto dig = token::capability_v2_signing_digest(std::span<const std::byte>(buf).first(token::kSignedSize));
      const auto sig = crypto::ed25519_sign(cap2_kp.value().seed, std::span<const crypto::Byte>(dig));
      REQUIRE(sig);
      for (std::size_t i = 0; i != 64; ++i) buf[token::kSignedSize + i] = std::byte{sig.value()[i]};
      REQUIRE(!port.verify_capability(as_span(buf), 1'010, scope).has_value());
    };
    check_bad_tok([](auto& b) { b[176] = std::byte{0}; });
    check_bad_tok([](auto& b) { b[176] = std::byte{10}; });
    for (const auto [off, len] : std::array<std::pair<std::size_t, std::size_t>, 5>{{{120, 16}, {136, 32}, {184, 8}, {192, 24}, {232, 16}}}) {
      check_bad_tok([=](auto& b) { std::fill_n(b.begin() + off, len, std::byte{0}); });
    }

    // HFSC 24 Raft revoke_issuer + RevokeSerialCommand + [issA, issB] re-revoke.
    ca::StateMachine ca_sm;
    REQUIRE(ca_sm.apply_committed({1, 1, ca::encode_command(ca::BootstrapCommand{scope.cluster_uuid, {1, filled<ca::Fingerprint>(0xaa)}, 3600, 60})}, 1));
    const auto apply_hfsc = [&](const ca::Command& c, std::uint64_t idx) {
      const auto b = ca::encode_hfsc_command(c, scope, filled<ports::Uuid>(0x77), 1, idx);
      REQUIRE(b);
      const auto dec = fmt::decode_raft_command_v2(b.value());
      REQUIRE(dec);
      return svc.apply_committed_hfsc_revoke(dec.value(), idx, 7, idx, &ca_sm);
    };
    REQUIRE(apply_hfsc(ca::RevokeIssuerCommand{scope.cluster_uuid, cap_key_id}, 5).ok());
    REQUIRE(apply_hfsc(ca::RevokeIssuerCommand{scope.cluster_uuid, cap2_id}, 6).ok());
    REQUIRE(apply_hfsc(ca::RevokeSerialCommand{scope.cluster_uuid, {1, 2, 3, 4, 5, 6, 7, 8, 9}}, 7).ok());
    REQUIRE(svc.min_cluster_epoch() == 6);
    auto cap3_kp = crypto::ed25519_generate();
    REQUIRE(cap3_kp);
    const auto cap3_id = filled<ports::Digest256>(0x1a);
    REQUIRE(port.register_key_role({cap3_id, ports::KeyRole::capability_issuer, 9, cap3_kp.value().public_key, scope}).ok());
    auto g3 = make_grant(opened_b.value, 8, 0x96);
    g3.key_epoch = 9;
    g3.scope = make_scope(9);
    const auto tok_cap3 = token::Issuer::create(cap3_id, std::move(cap3_kp.value()), 9, make_scope(9))->issue(g3);
    REQUIRE(tok_cap3);
    REQUIRE(apply_hfsc(ca::RevokeIssuerCommand{scope.cluster_uuid, cap_key_id}, 9).ok());
    REQUIRE(svc.min_cluster_epoch() == 9);
    const auto after_rev = port.verify_capability(tok_bytes, 1'012, scope);
    REQUIRE(!after_rev.has_value() && after_rev.error().code == ports::PortErrc::revoked_key);

    // Concurrent TSan test: register_key_role + revoke_issuer + verify_*.
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
      threads.emplace_back([&, t] {
        for (int i = 0; i < 8; ++i) {
          if (auto kp = crypto::ed25519_generate()) {
            auto kid = filled<ports::Digest256>(static_cast<std::uint8_t>(0xc0 + t * 8 + i));
            (void)port.register_key_role({kid, ports::KeyRole::capability_issuer, 1, kp.value().public_key, scope});
            (void)port.revoke_issuer(kid, 10 + static_cast<std::uint64_t>(i));
          }
          (void)port.verify_receipt_v2(signed_r.value());
          (void)port.verify_quorum_cert_v21({cert, old_cfg, std::nullopt, payload_digest, fmt::kCommunityV2FullMask});
          (void)port.verify_capability(as_span(*tok_cap3), 1'012, scope);
        }
      });
    }
    for (auto& th : threads) th.join();
  }

  // Reopen WAL-backed CapabilityAuthService and verify revocation persisted.
  auto reopened = authorization::CapabilityAuthService::open_with_wal(dir);
  REQUIRE(reopened && reopened.value()->min_cluster_epoch() == 17);
  const auto re_reg = reopened.value()->register_key_role(
      {cap_key_id, ports::KeyRole::capability_issuer, 2,
       cap_kp.value().public_key, scope});
  REQUIRE(!re_reg.ok() && re_reg.error().code == ports::PortErrc::revoked_key);

  std::filesystem::remove_all(dir);
}

}  // namespace

int main() {
  live_session_clock_gate_and_replay_protection();
  capability_auth_port_5way_key_isolation_receipts_and_qc_v21();
  std::cout << "capability authorization contract: ok\n";
  return 0;
}
