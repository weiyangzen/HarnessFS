#pragma once

#include "harnessfs/security/ca/ca.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

namespace harnessfs::security::identity {

using PrincipalId = ca::Identity;

struct NumericIdentity {
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::vector<std::uint32_t> supplementary_groups;

  friend bool operator==(const NumericIdentity&, const NumericIdentity&) =
      default;
};

struct CertificateKey {
  ca::Authority issuer;
  ca::CertificateSerial serial{};

  friend constexpr bool operator==(const CertificateKey&,
                                   const CertificateKey&) = default;
};

enum class Errc {
  none = 0,
  invalid_update,
  stale_commit,
  unknown_identity,
  revoked_credential,
  stale_identity,
  foreign_identity,
  certificate_rejected,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none:
      return "none";
    case Errc::invalid_update:
      return "invalid_update";
    case Errc::stale_commit:
      return "stale_commit";
    case Errc::unknown_identity:
      return "unknown_identity";
    case Errc::revoked_credential:
      return "revoked_credential";
    case Errc::stale_identity:
      return "stale_identity";
    case Errc::foreign_identity:
      return "foreign_identity";
    case Errc::certificate_rejected:
      return "certificate_rejected";
  }
  return "unknown";
}

struct Error {
  Errc code{Errc::none};
  ca::CertificateErrc certificate_error{ca::CertificateErrc::none};

  friend constexpr bool operator==(const Error&, const Error&) = default;
};

struct Status {
  Error error{};
  [[nodiscard]] explicit operator bool() const noexcept {
    return error.code == Errc::none;
  }
};

template <class T>
struct Result {
  std::optional<T> value;
  Error error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return value.has_value();
  }
};

// This token has no public constructor carrying trusted data. Authorization
// code obtains its numeric IDs only through Directory::verify(), which checks
// current CA boundaries, revocation, and mapping revision again.
class AuthenticatedIdentity final {
 public:
  AuthenticatedIdentity() = default;

  [[nodiscard]] const PrincipalId& principal() const noexcept;
  [[nodiscard]] std::uint64_t expires_at_unix_seconds() const noexcept;
  [[nodiscard]] bool authenticated() const noexcept;

 private:
  friend class Directory;
  AuthenticatedIdentity(ca::CertificateEvidence certificate,
                        NumericIdentity numeric,
                        std::uint64_t mapping_revision,
                        std::shared_ptr<const void> directory_authority);

  ca::CertificateEvidence certificate_;
  NumericIdentity numeric_;
  std::uint64_t mapping_revision_{};
  std::shared_ptr<const void> directory_authority_;
};

// A deterministic, commit-indexed principal-to-POSIX map. Every mutation must
// carry a strictly newer committed index. Mapping changes and revocations make
// previously issued tokens fail before their IDs reach authorization logic.
class Directory final {
 public:
  static constexpr std::size_t kMaximumSupplementaryGroups = 64;

  Directory();
  ~Directory();
  Directory(Directory&&) noexcept;
  Directory& operator=(Directory&&) noexcept;
  Directory(const Directory&) = delete;
  Directory& operator=(const Directory&) = delete;

  [[nodiscard]] Status upsert(PrincipalId principal,
                              NumericIdentity identity,
                              std::uint64_t committed_index);
  [[nodiscard]] Status erase(PrincipalId principal,
                             std::uint64_t committed_index);
  [[nodiscard]] Status revoke(CertificateKey credential,
                              std::uint64_t committed_index);

  [[nodiscard]] Result<AuthenticatedIdentity> authenticate(
      const ca::CertificateEvidence& certificate,
      const ca::TrustSnapshot& trust,
      std::uint64_t now_unix_seconds) const;
  [[nodiscard]] Result<NumericIdentity> verify(
      const AuthenticatedIdentity& identity,
      const ca::TrustSnapshot& trust,
      std::uint64_t now_unix_seconds) const;

  [[nodiscard]] std::uint64_t last_applied_index() const noexcept;
  [[nodiscard]] std::size_t mapping_count() const noexcept;
  [[nodiscard]] std::size_t revocation_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::security::identity
