#pragma once

#include "harnessfs/capability/token/token.hpp"

#include <functional>
#include <span>
#include <utility>

namespace harnessfs::capability::authorization {

enum class Decision : std::uint8_t { deny = 0, allow = 1 };

struct Request {
  token::ClusterId cluster{};
  token::PrincipalId principal{};
  token::ObjectId object{};
  token::Operation operation{};
  session::Term term{};
  session::SessionToken session{};
  bool session_active{};
  std::uint64_t session_expires_at_unix_seconds{};
  std::uint64_t now_unix_seconds{};
};

// Gate owns its frozen verifier configuration. Authorization is read-only and
// returns one non-diagnostic denial for every failure class.
class Gate final {
 public:
  Gate() = default;
  explicit Gate(token::Verifier verifier) noexcept;

  [[nodiscard]] Decision authorize(
      std::span<const std::byte> encoded, const Request& request) const noexcept;

  // The mutation boundary is part of the API so a denied request cannot be
  // accidentally applied while handling an authorization error. The callback
  // is invoked exactly once after an allow and never on a denial.
  template <class Mutation>
    requires std::invocable<Mutation>
  Decision authorize_and_apply(std::span<const std::byte> encoded,
                               const Request& request,
                               Mutation&& mutation) const {
    const auto decision = authorize(encoded, request);
    if (decision == Decision::deny) return decision;
    std::invoke(std::forward<Mutation>(mutation));
    return Decision::allow;
  }

 private:
  token::Verifier verifier_{};
};

}  // namespace harnessfs::capability::authorization
