#include "harnessfs/security/identity/identity.hpp"

#include <algorithm>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <tuple>
#include <utility>

namespace harnessfs::security::identity {
namespace {

template <std::size_t Size>
bool all_zero(const std::array<std::uint8_t, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

Error error(Errc code) { return {code, ca::CertificateErrc::none}; }

Error certificate_error(ca::CertificateErrc code) {
  return {Errc::certificate_rejected, code};
}

template <class T>
Result<T> failure(Error failure_error) {
  return {std::nullopt, failure_error};
}

bool valid_serial(std::span<const std::uint8_t> serial) noexcept {
  if (serial.empty() || serial.size() > 20) return false;
  return std::any_of(serial.begin(), serial.end(),
                     [](std::uint8_t byte) { return byte != 0; });
}

bool valid_key(const CertificateKey& key) {
  return ca::valid(key.issuer) && valid_serial(key.serial);
}

CertificateKey key_for(const ca::CertificateEvidence& certificate) {
  return {certificate.issuer, certificate.serial};
}

}  // namespace

AuthenticatedIdentity::AuthenticatedIdentity(
    ca::CertificateEvidence certificate, NumericIdentity numeric,
    std::uint64_t mapping_revision,
    std::shared_ptr<const void> directory_authority)
    : certificate_(std::move(certificate)),
      numeric_(std::move(numeric)),
      mapping_revision_(mapping_revision),
      directory_authority_(std::move(directory_authority)) {}

const PrincipalId& AuthenticatedIdentity::principal() const noexcept {
  return certificate_.subject_id;
}

std::uint64_t AuthenticatedIdentity::expires_at_unix_seconds() const noexcept {
  return certificate_.not_after_unix_seconds;
}

bool AuthenticatedIdentity::authenticated() const noexcept {
  return mapping_revision_ != 0 && directory_authority_ != nullptr;
}

struct Directory::Impl {
  struct Mapping {
    NumericIdentity numeric;
    std::uint64_t revision{};
  };

  struct KeyLess {
    bool operator()(const CertificateKey& left,
                    const CertificateKey& right) const {
      return std::tie(left.issuer.generation, left.issuer.fingerprint,
                      left.serial) <
             std::tie(right.issuer.generation, right.issuer.fingerprint,
                      right.serial);
    }
  };

  mutable std::shared_mutex mutex;
  std::map<PrincipalId, Mapping> mappings;
  std::set<CertificateKey, KeyLess> revocations;
  std::uint64_t last_applied{};
  std::shared_ptr<const void> authority = std::make_shared<const int>(0);
};

Directory::Directory() : impl_(std::make_unique<Impl>()) {}
Directory::~Directory() = default;
Directory::Directory(Directory&&) noexcept = default;
Directory& Directory::operator=(Directory&&) noexcept = default;

Status Directory::upsert(PrincipalId principal, NumericIdentity identity,
                         std::uint64_t committed_index) {
  if (all_zero(principal) ||
      identity.supplementary_groups.size() >
          kMaximumSupplementaryGroups) {
    return {error(Errc::invalid_update)};
  }
  std::sort(identity.supplementary_groups.begin(),
            identity.supplementary_groups.end());
  identity.supplementary_groups.erase(
      std::unique(identity.supplementary_groups.begin(),
                  identity.supplementary_groups.end()),
      identity.supplementary_groups.end());

  std::unique_lock lock(impl_->mutex);
  if (committed_index == 0 || committed_index <= impl_->last_applied) {
    return {error(Errc::stale_commit)};
  }
  impl_->mappings.insert_or_assign(
      std::move(principal),
      Impl::Mapping{std::move(identity), committed_index});
  impl_->last_applied = committed_index;
  return {};
}

Status Directory::erase(PrincipalId principal,
                        std::uint64_t committed_index) {
  if (all_zero(principal)) return {error(Errc::invalid_update)};
  std::unique_lock lock(impl_->mutex);
  if (committed_index == 0 || committed_index <= impl_->last_applied) {
    return {error(Errc::stale_commit)};
  }
  const auto found = impl_->mappings.find(principal);
  if (found == impl_->mappings.end()) {
    return {error(Errc::unknown_identity)};
  }
  impl_->mappings.erase(found);
  impl_->last_applied = committed_index;
  return {};
}

Status Directory::revoke(CertificateKey credential,
                         std::uint64_t committed_index) {
  if (!valid_key(credential)) return {error(Errc::invalid_update)};
  std::unique_lock lock(impl_->mutex);
  if (committed_index == 0 || committed_index <= impl_->last_applied) {
    return {error(Errc::stale_commit)};
  }
  impl_->revocations.insert(std::move(credential));
  impl_->last_applied = committed_index;
  return {};
}

Result<AuthenticatedIdentity> Directory::authenticate(
    const ca::CertificateEvidence& certificate,
    const ca::TrustSnapshot& trust,
    std::uint64_t now_unix_seconds) const {
  const auto verified_res =
      ca::verify_certificate_evidence(trust, certificate, now_unix_seconds);
  if (!verified_res) {
    return failure<AuthenticatedIdentity>(
        certificate_error(verified_res.status.code));
  }
  const auto& verified = *verified_res.evidence;

  std::shared_lock lock(impl_->mutex);
  if (impl_->revocations.contains(key_for(verified))) {
    return failure<AuthenticatedIdentity>(error(Errc::revoked_credential));
  }
  const auto found = impl_->mappings.find(verified.subject_id);
  if (found == impl_->mappings.end()) {
    return failure<AuthenticatedIdentity>(error(Errc::unknown_identity));
  }
  return {AuthenticatedIdentity(verified, found->second.numeric,
                                found->second.revision, impl_->authority),
          {}};
}

Result<NumericIdentity> Directory::verify(
    const AuthenticatedIdentity& identity,
    const ca::TrustSnapshot& trust,
    std::uint64_t now_unix_seconds) const {
  if (!identity.authenticated() ||
      identity.directory_authority_.get() != impl_->authority.get()) {
    return failure<NumericIdentity>(error(Errc::foreign_identity));
  }
  const auto certificate_status =
      ca::verify_certificate(trust, identity.certificate_, now_unix_seconds);
  if (!certificate_status) {
    return failure<NumericIdentity>(
        certificate_error(certificate_status.code));
  }

  std::shared_lock lock(impl_->mutex);
  if (impl_->revocations.contains(key_for(identity.certificate_))) {
    return failure<NumericIdentity>(error(Errc::revoked_credential));
  }
  const auto found = impl_->mappings.find(identity.certificate_.subject_id);
  if (found == impl_->mappings.end() ||
      found->second.revision != identity.mapping_revision_ ||
      found->second.numeric != identity.numeric_) {
    return failure<NumericIdentity>(error(Errc::stale_identity));
  }
  return {found->second.numeric, {}};
}

std::uint64_t Directory::last_applied_index() const noexcept {
  std::shared_lock lock(impl_->mutex);
  return impl_->last_applied;
}

std::size_t Directory::mapping_count() const noexcept {
  std::shared_lock lock(impl_->mutex);
  return impl_->mappings.size();
}

std::size_t Directory::revocation_count() const noexcept {
  std::shared_lock lock(impl_->mutex);
  return impl_->revocations.size();
}

}  // namespace harnessfs::security::identity
