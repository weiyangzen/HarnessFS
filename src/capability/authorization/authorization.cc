#include "harnessfs/capability/authorization/authorization.hpp"

namespace harnessfs::capability::authorization {

Gate::Gate(token::Verifier verifier) noexcept
    : verifier_(std::move(verifier)) {}

Decision Gate::authorize(std::span<const std::byte> encoded,
                         const Request& request) const noexcept {
  if (!request.session_active ||
      request.now_unix_seconds >= request.session_expires_at_unix_seconds) {
    return Decision::deny;
  }
  const auto capability = verifier_.verify(encoded, request.now_unix_seconds);
  if (!capability) return Decision::deny;
  const auto& grant = capability->grant;
  if (grant.cluster != request.cluster ||
      grant.principal != request.principal || grant.object != request.object ||
      grant.operation != request.operation || grant.term != request.term ||
      grant.session != request.session) {
    return Decision::deny;
  }
  return Decision::allow;
}

}  // namespace harnessfs::capability::authorization
