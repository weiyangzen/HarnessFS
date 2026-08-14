#include "harnessfs/security/identity/identity.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace ca = harnessfs::security::ca;
namespace identity = harnessfs::security::identity;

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

ca::Authority authority(std::uint64_t generation, std::uint8_t byte) {
  return {generation, filled<ca::Fingerprint>(byte)};
}

ca::TrustSnapshot trust() {
  return {id(0x11), authority(2, 0x22), std::nullopt, 300, 120, 10};
}

ca::CertificateEvidence credential(ca::Authority issuer =
                                       authority(2, 0x22),
                                   std::uint8_t principal = 0x31,
                                   std::uint8_t serial = 0x41) {
  return {true,
          true,
          id(0x11),
          id(principal),
          filled<ca::CertificateSerial>(serial),
          issuer,
          1'000,
          1'200};
}

identity::NumericIdentity numeric(std::uint32_t uid = 1001) {
  return {uid, 2001, {4001, 3001, 4001}};
}

void valid_short_lived_credentials_map_deterministically() {
  identity::Directory directory;
  REQUIRE(directory.upsert(id(0x31), numeric(), 1));
  REQUIRE(directory.mapping_count() == 1);
  REQUIRE(directory.last_applied_index() == 1);

  const auto first = directory.authenticate(credential(), trust(), 1'100);
  const auto second = directory.authenticate(credential(), trust(), 1'100);
  REQUIRE(first && second);
  REQUIRE(first.value->authenticated());
  REQUIRE(first.value->principal() == id(0x31));
  REQUIRE(first.value->expires_at_unix_seconds() == 1'200);
  const auto first_numeric = directory.verify(*first.value, trust(), 1'100);
  const auto second_numeric = directory.verify(*second.value, trust(), 1'100);
  REQUIRE(first_numeric && second_numeric);
  REQUIRE(first_numeric.value == second_numeric.value);
  REQUIRE(first_numeric.value->uid == 1001);
  REQUIRE(first_numeric.value->gid == 2001);
  REQUIRE(first_numeric.value->supplementary_groups ==
          std::vector<std::uint32_t>({3001, 4001}));
}

void unknown_malformed_and_invalid_certificates_never_map() {
  identity::Directory directory;
  REQUIRE(directory.upsert(id(0x31), numeric(), 1));
  const auto current = trust();

  auto unknown = credential(authority(2, 0x22), 0x32);
  auto result = directory.authenticate(unknown, current, 1'100);
  REQUIRE(!result && result.error.code == identity::Errc::unknown_identity);

  auto malformed = credential();
  malformed.serial = {};
  result = directory.authenticate(malformed, current, 1'100);
  REQUIRE(!result && result.error.code == identity::Errc::certificate_rejected);
  REQUIRE(result.error.certificate_error ==
          ca::CertificateErrc::malformed_certificate);

  auto wrong_cluster = credential();
  wrong_cluster.cluster_id = id(0x12);
  result = directory.authenticate(wrong_cluster, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::wrong_cluster);

  auto unverified = credential();
  unverified.chain_verified = false;
  result = directory.authenticate(unverified, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::certificate_chain_unverified);

  result = directory.authenticate(credential(), current, 999);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::certificate_not_yet_valid);
  result = directory.authenticate(credential(), current, 1'200);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::certificate_expired);

  auto long_lived = credential();
  long_lived.not_after_unix_seconds = 1'301;
  result = directory.authenticate(long_lived, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::certificate_lifetime_too_long);

  auto unknown_ca = credential(authority(7, 0x27));
  result = directory.authenticate(unknown_ca, current, 1'100);
  REQUIRE(!result && result.error.certificate_error ==
                         ca::CertificateErrc::untrusted_authority);
}

void revocation_and_mapping_changes_fence_issued_tokens() {
  identity::Directory revoked_directory;
  REQUIRE(revoked_directory.upsert(id(0x31), numeric(), 1));
  const auto issued =
      revoked_directory.authenticate(credential(), trust(), 1'100);
  REQUIRE(issued);
  REQUIRE(revoked_directory.revoke(
      {credential().issuer, credential().serial}, 2));
  REQUIRE(revoked_directory.revocation_count() == 1);
  auto checked = revoked_directory.verify(*issued.value, trust(), 1'100);
  REQUIRE(!checked && checked.error.code == identity::Errc::revoked_credential);
  auto repeated =
      revoked_directory.authenticate(credential(), trust(), 1'100);
  REQUIRE(!repeated &&
          repeated.error.code == identity::Errc::revoked_credential);

  identity::Directory changed_directory;
  REQUIRE(changed_directory.upsert(id(0x31), numeric(), 1));
  const auto old = changed_directory.authenticate(credential(), trust(), 1'100);
  REQUIRE(old);
  REQUIRE(changed_directory.upsert(id(0x31), numeric(1002), 2));
  checked = changed_directory.verify(*old.value, trust(), 1'100);
  REQUIRE(!checked && checked.error.code == identity::Errc::stale_identity);
  const auto replacement =
      changed_directory.authenticate(credential(), trust(), 1'100);
  REQUIRE(replacement);
  REQUIRE(changed_directory.verify(*replacement.value, trust(), 1'100)
              .value->uid == 1002);
  REQUIRE(changed_directory.erase(id(0x31), 3));
  checked = changed_directory.verify(*replacement.value, trust(), 1'100);
  REQUIRE(!checked && checked.error.code == identity::Errc::stale_identity);
}

void authorization_rechecks_expiry_ca_boundary_and_token_origin() {
  identity::Directory directory;
  REQUIRE(directory.upsert(id(0x31), numeric(), 1));
  auto overlap = trust();
  overlap.retiring_authority =
      ca::RetiringAuthority{authority(1, 0x21), 1'050, 1'150};
  const auto old_credential = credential(authority(1, 0x21));
  const auto old_token =
      directory.authenticate(old_credential, overlap, 1'149);
  const auto new_token = directory.authenticate(credential(), overlap, 1'149);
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
  status = directory.revoke({authority(2, 0x22), {}}, 2);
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
  } catch (const std::exception& exception) {
    std::cerr << exception.what() << '\n';
    return 1;
  }
  return 0;
}
