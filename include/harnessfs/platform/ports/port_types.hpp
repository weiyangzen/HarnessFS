#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace harnessfs::platform::ports {

using Byte = crypto::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = crypto::Digest256;
using Signature512 = format::Signature512;
using Ed25519PublicKey = crypto::Ed25519PublicKey;
using ClusterId = cluster::ClusterId;
using KeyEpoch = cluster::KeyEpoch;
using InodeId = cluster::InodeId;
using AuthorityScopeId = Digest256;
using CellUuid = Uuid;

struct AuthorityScope {
  ClusterId cluster_uuid{};
  CellUuid cell_uuid{};
  AuthorityScopeId authority_scope_id{};
  std::uint64_t authority_epoch{};

  friend bool operator==(const AuthorityScope&,
                         const AuthorityScope&) = default;
};

enum class PortErrc : std::uint16_t {
  none = 0,
  invalid_argument,
  not_found,
  already_exists,
  overloaded,
  unavailable,
  deadline_exceeded,
  cancelled,
  stale_epoch,
  stale_term,
  quorum_unavailable,
  permission_denied,
  unauthenticated,
  revoked_key,
  key_role_violation,
  replay_detected,
  corrupt_data,
  checksum_mismatch,
  insufficient_shards,
  unsupported_feature,
  no_space,
  repair_reserve_protected,
  conflict,
  io_error,
  internal_error,
};

[[nodiscard]] std::string_view to_string(PortErrc code) noexcept;
[[nodiscard]] int to_errno(PortErrc code) noexcept;

struct PortError {
  PortErrc code{PortErrc::none};
  int sys_errno{0};
  std::uint64_t detail{0};
  std::string message{};

  friend bool operator==(const PortError&, const PortError&) = default;
};

[[nodiscard]] PortError make_port_error(PortErrc code,
                                        std::string message = {},
                                        std::uint64_t detail = 0);

template <class T>
class Result {
 public:
  static Result success(T value) noexcept(
      std::is_nothrow_move_constructible_v<T>) {
    Result r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static Result failure(PortErrc code, std::string message = {},
                        std::uint64_t detail = 0) {
    Result r;
    r.error_ = make_port_error(code, std::move(message), detail);
    return r;
  }

  static Result failure(PortError error) {
    Result r;
    r.error_ = std::move(error);
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const PortError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  PortError error_{};
};

class Status {
 public:
  static Status success() noexcept { return Status{}; }

  static Status failure(PortErrc code, std::string message = {},
                        std::uint64_t detail = 0) {
    Status s;
    s.error_ = make_port_error(code, std::move(message), detail);
    return s;
  }

  static Status failure(PortError error) {
    Status s;
    s.error_ = std::move(error);
    return s;
  }

  [[nodiscard]] bool ok() const noexcept {
    return error_.code == PortErrc::none;
  }
  [[nodiscard]] explicit operator bool() const noexcept { return ok(); }
  [[nodiscard]] const PortError& error() const noexcept { return error_; }

 private:
  PortError error_{};
};

}  // namespace harnessfs::platform::ports
