#include "harnessfs/security/ca/ca.hpp"
#include "test_pki.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace ca = harnessfs::security::ca;
namespace pki = harnessfs::security::ca::test_pki;
namespace ports = harnessfs::platform::ports;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

template <class T>
T filled(std::uint8_t byte) {
  T result{};
  result.fill(byte);
  return result;
}

ca::Identity identity(std::uint8_t byte) { return filled<ca::Identity>(byte); }

ca::Authority authority(std::uint64_t generation, std::uint8_t byte) {
  return {generation, filled<ca::Fingerprint>(byte)};
}

ca::CommittedEntry entry(ca::LogIndex index, const ca::Command& command,
                         ca::LogTerm term = 1) {
  return {index, term, ca::encode_command(command)};
}

ca::CommittedEntry hfsc_entry(ca::LogIndex index, const ca::Command& command,
                              ca::LogTerm term = 1) {
  ports::AuthorityScope scope{identity(0x11), identity(0x01), {}, 1};
  auto enc = ca::encode_hfsc_command(command, scope, identity(0x02), 1, index);
  REQUIRE(enc);
  return {index, term, std::move(enc).value()};
}

ca::BootstrapCommand bootstrap(const ca::Authority& auth) {
  return {identity(0x11), auth, 300, 120};
}

void proposals_do_not_change_trust_before_raft_commit() {
  const auto ca1 = pki::create_ca("ca-1", 1, 1);
  ca::StateMachine state;
  const auto uncommitted =
      entry(1, bootstrap({1, ca1.fingerprint}));
  const auto rejected = state.apply_committed(uncommitted, 0);
  REQUIRE(!rejected);
  REQUIRE(rejected.code == ca::StateErrc::uncommitted_entry);
  REQUIRE(!state.snapshot());
  REQUIRE(!state.authentication_policy());
  REQUIRE(state.last_applied_index() == 0);

  REQUIRE(state.apply_committed(hfsc_entry(1, bootstrap({1, ca1.fingerprint})),
                                1));
  REQUIRE(state.snapshot());
  REQUIRE(state.snapshot()->commit_index == 1);
  REQUIRE(state.last_applied_index() == 1);
}

void committed_rotation_has_a_strict_bounded_overlap_and_replays() {
  const auto ca1 = pki::create_ca("ca-1", 1, 1);
  const auto ca2 = pki::create_ca("ca-2", 2, 2);

  const auto e1 = hfsc_entry(1, bootstrap({1, ca1.fingerprint}));
  const ca::RotateCommand rotation{
      identity(0x11), 1, {2, ca2.fingerprint}, 1'040, 1'100};
  const auto e2 = hfsc_entry(2, rotation);

  ca::StateMachine state;
  REQUIRE(state.apply_committed(e1, 2));
  const auto before = *state.snapshot();
  REQUIRE((before.active_authority == ca::Authority{1, ca1.fingerprint}));
  REQUIRE(!before.retiring_authority);

  REQUIRE(state.apply_committed(e2, 2));
  const auto overlap = *state.snapshot();
  REQUIRE((overlap.active_authority == ca::Authority{2, ca2.fingerprint}));
  REQUIRE(overlap.retiring_authority);
  REQUIRE((overlap.retiring_authority->authority ==
           ca::Authority{1, ca1.fingerprint}));
  REQUIRE(overlap.retiring_authority->activated_at_unix_seconds == 1'040);
  REQUIRE(overlap.retiring_authority->accepted_before_unix_seconds == 1'100);
  REQUIRE(overlap.commit_index == 2);

  const auto old_leaf =
      pki::create_leaf(ca1, identity(0x11), identity(0x31), 101);
  const auto new_leaf =
      pki::create_leaf(ca2, identity(0x11), identity(0x31), 102);
  const auto old_ev = pki::make_evidence(old_leaf, ca1);
  const auto new_ev = pki::make_evidence(new_leaf, ca2);

  REQUIRE(ca::verify_certificate(overlap, old_ev, 1'099));
  REQUIRE(ca::verify_certificate(overlap, new_ev, 1'099));
  REQUIRE(ca::verify_certificate(overlap, new_ev, 1'100));
  const auto boundary = ca::verify_certificate(overlap, old_ev, 1'100);
  REQUIRE(!boundary);
  REQUIRE(boundary.code == ca::CertificateErrc::retired_authority);

  const auto policy = state.authentication_policy();
  REQUIRE(policy);
  REQUIRE(policy->active_authority_generation == 2);
  REQUIRE(policy->active_issuer_fingerprint == ca2.fingerprint);
  REQUIRE(policy->retiring_authority);
  REQUIRE(policy->retiring_authority->generation == 1);
  REQUIRE(policy->retiring_authority->issuer_fingerprint == ca1.fingerprint);
  REQUIRE(policy->retiring_authority->accepted_before_unix_seconds == 1'100);
  REQUIRE(policy->commit_index == 2);

  const ca::RetireCommand retirement{identity(0x11), 2, 1, 1'100};
  const auto e3 = hfsc_entry(3, retirement);
  REQUIRE(state.apply_committed(e3, 3));
  REQUIRE(!state.snapshot()->retiring_authority);
  REQUIRE(ca::verify_certificate(*state.snapshot(), new_ev, 1'100));
  REQUIRE(ca::verify_certificate(*state.snapshot(), old_ev, 1'099).code ==
          ca::CertificateErrc::untrusted_authority);

  ca::StateMachine replay;
  REQUIRE(replay.apply_committed(e1, 3));
  REQUIRE(replay.apply_committed(e2, 3));
  REQUIRE(replay.apply_committed(e3, 3));
  REQUIRE(replay.snapshot() == state.snapshot());
  REQUIRE(replay.authentication_policy() == state.authentication_policy());
}

void invalid_commands_and_entries_fail_atomically() {
  const auto ca1 = pki::create_ca("ca-1", 1, 1);
  ca::StateMachine state;
  auto malformed = entry(1, bootstrap({1, ca1.fingerprint}));
  malformed.command.pop_back();
  auto status = state.apply_committed(malformed, 1);
  REQUIRE(!status && status.code == ca::StateErrc::malformed_command);
  REQUIRE(state.last_applied_index() == 0);

  auto zero_term = entry(1, bootstrap({1, ca1.fingerprint}), 0);
  status = state.apply_committed(zero_term, 1);
  REQUIRE(!status && status.code == ca::StateErrc::uncommitted_entry);
  REQUIRE(state.apply_committed(entry(1, bootstrap({1, ca1.fingerprint})), 1));
  const auto original = state.snapshot();

  auto duplicate = state.apply_committed(
      entry(1, bootstrap({1, ca1.fingerprint})), 1);
  REQUIRE(!duplicate && duplicate.code == ca::StateErrc::stale_entry);
  auto second_bootstrap = state.apply_committed(
      entry(2, bootstrap({1, ca1.fingerprint})), 2);
  REQUIRE(!second_bootstrap &&
          second_bootstrap.code == ca::StateErrc::already_bootstrapped);

  ca::RotateCommand wrong_cluster{identity(0x12), 1, authority(2, 0x22),
                                  1'000, 1'050};
  status = state.apply_committed(entry(2, wrong_cluster), 2);
  REQUIRE(!status && status.code == ca::StateErrc::wrong_cluster);

  ca::RotateCommand too_long{identity(0x11), 1, authority(2, 0x22),
                            1'000, 1'121};
  status = state.apply_committed(entry(2, too_long), 2);
  REQUIRE(!status && status.code == ca::StateErrc::overlap_out_of_bounds);

  ca::RotateCommand skipped_generation{identity(0x11), 1, authority(3, 0x23),
                                       1'000, 1'050};
  status = state.apply_committed(entry(2, skipped_generation), 2);
  REQUIRE(!status && status.code == ca::StateErrc::invalid_command);
  REQUIRE(state.snapshot() == original);
  REQUIRE(state.last_applied_index() == 1);

  ca::RotateCommand valid_rotation{identity(0x11), 1, authority(2, 0x22),
                                   1'000, 1'050};
  REQUIRE(state.apply_committed(entry(2, valid_rotation), 2));
  ca::RotateCommand concurrent{identity(0x11), 2, authority(3, 0x23),
                               1'010, 1'060};
  status = state.apply_committed(entry(3, concurrent), 3);
  REQUIRE(!status && status.code == ca::StateErrc::rotation_in_progress);

  ca::RetireCommand early{identity(0x11), 2, 1, 1'049};
  status = state.apply_committed(entry(3, early), 3);
  REQUIRE(!status && status.code == ca::StateErrc::overlap_out_of_bounds);
  REQUIRE(state.last_applied_index() == 2);
}

void certificate_misuse_matrix_fails_closed() {
  const auto ca1 = pki::create_ca("ca-1", 1, 1);
  ca::StateMachine state;
  REQUIRE(state.apply_committed(entry(1, bootstrap({1, ca1.fingerprint})), 1));
  const auto trust = *state.snapshot();

  const auto good_leaf =
      pki::create_leaf(ca1, identity(0x11), identity(0x31), 500, "clientAuth",
                       1'000, 1'200);
  const auto good = pki::make_evidence(good_leaf, ca1);
  REQUIRE(ca::verify_certificate(trust, good, 1'100));

  ca::CertificateEvidence absent = good;
  absent.certificate_bytes.clear();
  REQUIRE(ca::verify_certificate(trust, absent, 1'100).code ==
          ca::CertificateErrc::certificate_absent);

  ca::CertificateEvidence tampered = good;
  tampered.certificate_bytes.back() ^= 0xFFU;
  const auto tampered_res = ca::verify_certificate(trust, tampered, 1'100);
  REQUIRE(!tampered_res);
  REQUIRE(tampered_res.code == ca::CertificateErrc::malformed_certificate ||
          tampered_res.code == ca::CertificateErrc::certificate_chain_unverified);

  const auto no_san_leaf =
      pki::create_leaf(ca1, identity(0x11), identity(0x31), 501, "clientAuth",
                       1'000, 1'200, false);
  REQUIRE(ca::verify_certificate(trust, pki::make_evidence(no_san_leaf, ca1),
                                 1'100)
              .code == ca::CertificateErrc::malformed_certificate);

  const auto wrong_cluster_leaf =
      pki::create_leaf(ca1, identity(0x12), identity(0x31), 502, "clientAuth",
                       1'000, 1'200);
  REQUIRE(ca::verify_certificate(trust,
                                 pki::make_evidence(wrong_cluster_leaf, ca1),
                                 1'100)
              .code == ca::CertificateErrc::wrong_cluster);

  REQUIRE(ca::verify_certificate(trust, good, 999).code ==
          ca::CertificateErrc::certificate_not_yet_valid);
  REQUIRE(ca::verify_certificate(trust, good, 1'200).code ==
          ca::CertificateErrc::certificate_expired);

  const auto too_long_leaf =
      pki::create_leaf(ca1, identity(0x11), identity(0x31), 503, "clientAuth",
                       1'000, 1'301);
  REQUIRE(ca::verify_certificate(trust, pki::make_evidence(too_long_leaf, ca1),
                                 1'100)
              .code == ca::CertificateErrc::certificate_lifetime_too_long);

  const auto rogue_ca = pki::create_ca("rogue-ca", 99, 1);
  const auto rogue_leaf =
      pki::create_leaf(rogue_ca, identity(0x11), identity(0x31), 504,
                       "clientAuth", 1'000, 1'200, true,
                       pki::KeyAlgorithm::ec_p256, 1);
  REQUIRE(ca::verify_certificate(trust, pki::make_evidence(rogue_leaf, rogue_ca),
                                 1'100)
              .code == ca::CertificateErrc::untrusted_authority);

  auto unbounded = trust;
  unbounded.retiring_authority =
      ca::RetiringAuthority{authority(9, 0x29), 1'000, 1'121};
  REQUIRE(!ca::valid(unbounded));
  REQUIRE(ca::verify_certificate(unbounded, good, 1'100).code ==
          ca::CertificateErrc::invalid_trust_snapshot);
}

}  // namespace

int main() {
  try {
    proposals_do_not_change_trust_before_raft_commit();
    committed_rotation_has_a_strict_bounded_overlap_and_replays();
    invalid_commands_and_entries_fail_atomically();
    certificate_misuse_matrix_fails_closed();
  } catch (const std::exception& exception) {
    std::cerr << exception.what() << '\n';
    return 1;
  }
  return 0;
}
