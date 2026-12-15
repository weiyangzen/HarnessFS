#include "harnessfs/security/identity/identity.hpp"
#include "../ca/test_pki.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace ca = harnessfs::security::ca;
namespace identity = harnessfs::security::identity;
namespace pki = harnessfs::security::ca::test_pki;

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

ca::Identity id(std::uint8_t byte) { return filled<ca::Identity>(byte); }

ca::CertificateEvidence make_verified_evidence(
    const pki::GeneratedCa& issuer_ca, std::uint8_t cluster = 0x11,
    std::uint8_t principal = 0x31, std::uint64_t serial_num = 0x41,
    const char* eku = "clientAuth", std::uint64_t not_before = 1'000,
    std::uint64_t not_after = 1'200) {
  const auto leaf = pki::create_leaf(issuer_ca, id(cluster), id(principal),
                                     serial_num, eku, not_before, not_after);
  auto ev = pki::make_evidence(leaf, issuer_ca);
  ev.cluster_id = id(cluster);
  ev.subject_id = id(principal);
  ev.serial = leaf.serial;
  ev.issuer = {issuer_ca.generation, issuer_ca.fingerprint};
  ev.not_before_unix_seconds = not_before;
  ev.not_after_unix_seconds = not_after;
  return ev;
}

identity::NumericIdentity numeric(std::uint32_t uid = 1001) {
  return {uid, 2001, {4001, 3001, 4001}};
}

void valid_short_lived_credentials_map_deterministically() {
  const auto ca2 = pki::create_ca("ca-2", 2, 2);
  const ca::TrustSnapshot trust{
      id(0x11), {2, ca2.fingerprint}, std::nullopt, 300, 120, 10};
  const auto cred = make_verified_evidence(ca2);

  identity::Directory directory;
  REQUIRE(directory.upsert(id(0x31), numeric(), 1));
  REQUIRE(directory.mapping_count() == 1);
  REQUIRE(directory.last_applied_index() == 1);

  const auto first = directory.authenticate(cred, trust, 1'100);
  const auto second = directory.authenticate(cred, trust, 1'100);
  REQUIRE(first && second);
  REQUIRE(first.value->authenticated());
  REQUIRE(first.value->principal() == id(0x31));
  REQUIRE(first.value->expires_at_unix_seconds() == 1'200);
  const auto first_numeric = directory.verify(*first.value, trust, 1'100);
  const auto second_numeric = directory.verify(*second.value, trust, 1'100);
  REQUIRE(first_numeric && second_numeric);
  REQUIRE(first_numeric.value == second_numeric.value);
  REQUIRE(first_numeric.value->uid == 1001);
  REQUIRE(first_numeric.value->gid == 2001);
  REQUIRE(first_numeric.value->supplementary_groups ==
          std::vector<std::uint32_t>({3001, 4001}));
}

void unknown_malformed_and_invalid_certificates_never_map() {
  const auto ca2 = pki::create_ca("ca-2", 2, 2);
  const ca::TrustSnapshot current{
      id(0x11), {2, ca2.fingerprint}, std::nullopt, 300, 120, 10};

  identity::Directory directory;
  REQUIRE(directory.upsert(id(0x31), numeric(), 1));

  auto unknown = make_verified_evidence(ca2, 0x11, 0x32, 0x42);
  auto result = directory.authenticate(unknown, current, 1'100);
  REQUIRE(!result && result.error.code == identity::Errc::unknown_identity);

  auto missing_der = make_verified_evidence(ca2);
  missing_der.certificate_bytes.clear();
  result = directory.authenticate(missing_der, current, 1'100);
  REQUIRE(!result && result.error.code == identity::Errc::certificate_rejected);
  REQUIRE(result.error.certificate_error ==
          ca::CertificateErrc::certificate_absent);

  auto tampered = make_verified_evidence(ca2);
  tampered.certificate_bytes.back() ^= 0x55U;
  result = directory.authenticate(tampered, current, 1'100);
  REQUIRE(!result && result.error.code == identity::Errc::certificate_rejected);
  REQUIRE(result.error.certificate_error ==
              ca::CertificateErrc::malformed_certificate ||
          result.error.certificate_error ==
              ca::CertificateErrc::certificate_chain_unverified);

  auto wrong_cluster = make_verified_evidence(ca2, 0x12, 0x31, 0x43);
  result = directory.authenticate(wrong_cluster, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::wrong_cluster);

  auto wrong_eku = make_verified_evidence(ca2, 0x11, 0x31, 0x44, "serverAuth");
  result = directory.authenticate(wrong_eku, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::wrong_extended_key_usage);

  const auto valid_cred = make_verified_evidence(ca2);
  result = directory.authenticate(valid_cred, current, 999);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::certificate_not_yet_valid);
  result = directory.authenticate(valid_cred, current, 1'200);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::certificate_expired);

  auto long_lived =
      make_verified_evidence(ca2, 0x11, 0x31, 0x45, "clientAuth", 1'000, 1'301);
  result = directory.authenticate(long_lived, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::certificate_lifetime_too_long);

  const auto rogue_ca = pki::create_ca("rogue-ca", 7, 7);
  auto unknown_ca = make_verified_evidence(rogue_ca, 0x11, 0x31, 0x46);
  result = directory.authenticate(unknown_ca, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::untrusted_authority);

  auto wrong_usages = make_verified_evidence(ca2, 0x11, 0x31, 0x47, "clientAuth");
  wrong_usages.usages = harnessfs::rpc::tls::ExtendedKeyUsage::server_auth;
  REQUIRE(ca::verify_certificate(current, wrong_usages, 1'100).code ==
          ca::CertificateErrc::wrong_extended_key_usage);
  result = directory.authenticate(wrong_usages, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::wrong_extended_key_usage);
}

void partial_evidence_cannot_bypass_revocation_or_zero_expiry() {
  const auto ca2 = pki::create_ca("ca-2", 2, 2);
  const ca::TrustSnapshot trust{
      id(0x11), {2, ca2.fingerprint}, std::nullopt, 300, 120, 10};
  const auto leaf =
      pki::create_leaf(ca2, id(0x11), id(0x31), 0x88, "clientAuth", 1'000, 1'200);
  auto partial = pki::make_evidence(leaf, ca2);
  partial.subject_id = id(0x31);

  identity::Directory directory;
  REQUIRE(directory.upsert(id(0x31), numeric(), 1));
  const auto issued = directory.authenticate(partial, trust, 1'100);
  REQUIRE(issued);
  REQUIRE(issued.value->expires_at_unix_seconds() == 1'200);
  REQUIRE(directory.verify(*issued.value, trust, 1'100));

  REQUIRE(directory.revoke({{2, ca2.fingerprint}, leaf.serial}, 2));
  auto reauth = directory.authenticate(partial, trust, 1'100);
  REQUIRE(!reauth && reauth.error.code == identity::Errc::revoked_credential);
  auto reverified = directory.verify(*issued.value, trust, 1'100);
  REQUIRE(!reverified &&
          reverified.error.code == identity::Errc::revoked_credential);
}

void revocation_and_mapping_changes_fence_issued_tokens() {
  const auto ca2 = pki::create_ca("ca-2", 2, 2);
  const ca::TrustSnapshot trust{
      id(0x11), {2, ca2.fingerprint}, std::nullopt, 300, 120, 10};
  const auto cred = make_verified_evidence(ca2);

  identity::Directory revoked_directory;
  REQUIRE(revoked_directory.upsert(id(0x31), numeric(), 1));
  const auto issued = revoked_directory.authenticate(cred, trust, 1'100);
  REQUIRE(issued);
  REQUIRE(revoked_directory.revoke({cred.issuer, cred.serial}, 2));
  REQUIRE(revoked_directory.revocation_count() == 1);
  auto checked = revoked_directory.verify(*issued.value, trust, 1'100);
  REQUIRE(!checked && checked.error.code == identity::Errc::revoked_credential);
  auto repeated = revoked_directory.authenticate(cred, trust, 1'100);
  REQUIRE(!repeated &&
          repeated.error.code == identity::Errc::revoked_credential);

  identity::Directory changed_directory;
  REQUIRE(changed_directory.upsert(id(0x31), numeric(), 1));
  const auto old = changed_directory.authenticate(cred, trust, 1'100);
  REQUIRE(old);
  REQUIRE(changed_directory.upsert(id(0x31), numeric(1002), 2));
  checked = changed_directory.verify(*old.value, trust, 1'100);
  REQUIRE(!checked && checked.error.code == identity::Errc::stale_identity);
  const auto replacement =
      changed_directory.authenticate(cred, trust, 1'100);
  REQUIRE(replacement);
  REQUIRE(changed_directory.verify(*replacement.value, trust, 1'100)
              .value->uid == 1002);
  REQUIRE(changed_directory.erase(id(0x31), 3));
  checked = changed_directory.verify(*replacement.value, trust, 1'100);
  REQUIRE(!checked && checked.error.code == identity::Errc::stale_identity);
}

void authorization_rechecks_expiry_ca_boundary_and_token_origin() {
  const auto ca1 = pki::create_ca("ca-1", 1, 1);
  const auto ca2 = pki::create_ca("ca-2", 2, 2);
  ca::TrustSnapshot overlap{
      id(0x11), {2, ca2.fingerprint}, std::nullopt, 300, 120, 10};
  overlap.retiring_authority =
      ca::RetiringAuthority{{1, ca1.fingerprint}, 1'050, 1'150};

  const auto old_credential = make_verified_evidence(ca1);
  const auto new_credential = make_verified_evidence(ca2);

  identity::Directory directory;
  REQUIRE(directory.upsert(id(0x31), numeric(), 1));
  const auto old_token =
      directory.authenticate(old_credential, overlap, 1'149);
  const auto new_token =
      directory.authenticate(new_credential, overlap, 1'149);
  REQUIRE(old_token && new_token);
  REQUIRE(directory.verify(*old_token.value, overlap, 1'149));
  REQUIRE(directory.verify(*new_token.value, overlap, 1'150));
  const auto old_after_boundary =
      directory.verify(*old_token.value, overlap, 1'150);
  REQUIRE(!old_after_boundary);
  REQUIRE(old_after_boundary.error.certificate_error ==
          ca::CertificateErrc::retired_authority);

  const auto after_expiry =
      directory.verify(*new_token.value, overlap, 1'200);
  REQUIRE(!after_expiry);
  REQUIRE(after_expiry.error.certificate_error ==
          ca::CertificateErrc::certificate_expired);

  identity::Directory foreign_directory;
  REQUIRE(foreign_directory.upsert(id(0x31), numeric(), 1));
  const auto foreign =
      foreign_directory.verify(*new_token.value, overlap, 1'149);
  REQUIRE(!foreign && foreign.error.code == identity::Errc::foreign_identity);
  const identity::AuthenticatedIdentity empty;
  REQUIRE(directory.verify(empty, overlap, 1'149).error.code ==
          identity::Errc::foreign_identity);
}

void committed_updates_are_monotonic_bounded_and_atomic() {
  const auto ca2 = pki::create_ca("ca-2", 2, 2);
  identity::Directory directory;
  auto too_many = numeric();
  too_many.supplementary_groups.assign(
      identity::Directory::kMaximumSupplementaryGroups + 1, 7);
  auto status = directory.upsert(id(0x31), too_many, 1);
  REQUIRE(!status && status.error.code == identity::Errc::invalid_update);
  REQUIRE(directory.last_applied_index() == 0);
  REQUIRE(directory.upsert(id(0x31), numeric(), 1));

  status = directory.upsert(id(0x32), numeric(1002), 1);
  REQUIRE(!status && status.error.code == identity::Errc::stale_commit);
  status = directory.revoke({{2, ca2.fingerprint}, {}}, 2);
  REQUIRE(!status && status.error.code == identity::Errc::invalid_update);
  REQUIRE(directory.last_applied_index() == 1);
  status = directory.erase(id(0x32), 2);
  REQUIRE(!status && status.error.code == identity::Errc::unknown_identity);
  REQUIRE(directory.last_applied_index() == 1);
  REQUIRE(directory.upsert(id(0x32), numeric(1002), 2));
}

}  // namespace

int main() {
  try {
    valid_short_lived_credentials_map_deterministically();
    unknown_malformed_and_invalid_certificates_never_map();
    revocation_and_mapping_changes_fence_issued_tokens();
    authorization_rechecks_expiry_ca_boundary_and_token_origin();
    committed_updates_are_monotonic_bounded_and_atomic();
    partial_evidence_cannot_bypass_revocation_or_zero_expiry();
  } catch (const std::exception& exception) {
    std::cerr << exception.what() << '\n';
    return 1;
  }
  return 0;
}
