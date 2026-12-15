#include <harnessfs/platform/ports/port_types.hpp>

#include <cerrno>
#include <utility>

namespace harnessfs::platform::ports {

std::string_view to_string(PortErrc code) noexcept {
  switch (code) {
    case PortErrc::none:
      return "none";
    case PortErrc::invalid_argument:
      return "invalid_argument";
    case PortErrc::not_found:
      return "not_found";
    case PortErrc::already_exists:
      return "already_exists";
    case PortErrc::overloaded:
      return "overloaded";
    case PortErrc::unavailable:
      return "unavailable";
    case PortErrc::deadline_exceeded:
      return "deadline_exceeded";
    case PortErrc::cancelled:
      return "cancelled";
    case PortErrc::stale_epoch:
      return "stale_epoch";
    case PortErrc::stale_term:
      return "stale_term";
    case PortErrc::quorum_unavailable:
      return "quorum_unavailable";
    case PortErrc::permission_denied:
      return "permission_denied";
    case PortErrc::unauthenticated:
      return "unauthenticated";
    case PortErrc::revoked_key:
      return "revoked_key";
    case PortErrc::key_role_violation:
      return "key_role_violation";
    case PortErrc::replay_detected:
      return "replay_detected";
    case PortErrc::corrupt_data:
      return "corrupt_data";
    case PortErrc::checksum_mismatch:
      return "checksum_mismatch";
    case PortErrc::insufficient_shards:
      return "insufficient_shards";
    case PortErrc::unsupported_feature:
      return "unsupported_feature";
    case PortErrc::no_space:
      return "no_space";
    case PortErrc::repair_reserve_protected:
      return "repair_reserve_protected";
    case PortErrc::conflict:
      return "conflict";
    case PortErrc::io_error:
      return "io_error";
    case PortErrc::internal_error:
      return "internal_error";
  }
  return "unknown";
}

int to_errno(PortErrc code) noexcept {
  switch (code) {
    case PortErrc::none:
      return 0;
    case PortErrc::invalid_argument:
      return EINVAL;
    case PortErrc::not_found:
      return ENOENT;
    case PortErrc::already_exists:
      return EEXIST;
    case PortErrc::overloaded:
      return EBUSY;
    case PortErrc::unavailable:
    case PortErrc::quorum_unavailable:
      return EAGAIN;
    case PortErrc::deadline_exceeded:
      return ETIMEDOUT;
    case PortErrc::cancelled:
      return ECANCELED;
    case PortErrc::stale_epoch:
    case PortErrc::stale_term:
      return ESTALE;
    case PortErrc::permission_denied:
    case PortErrc::unauthenticated:
    case PortErrc::revoked_key:
    case PortErrc::key_role_violation:
      return EACCES;
    case PortErrc::replay_detected:
    case PortErrc::conflict:
      return EEXIST;
    case PortErrc::corrupt_data:
    case PortErrc::checksum_mismatch:
    case PortErrc::insufficient_shards:
    case PortErrc::io_error:
      return EIO;
    case PortErrc::unsupported_feature:
      return ENOTSUP;
    case PortErrc::no_space:
    case PortErrc::repair_reserve_protected:
      return ENOSPC;
    case PortErrc::internal_error:
      return EFAULT;
  }
  return EIO;
}

PortError make_port_error(PortErrc code, std::string message,
                          std::uint64_t detail) {
  return PortError{code, to_errno(code), detail, std::move(message)};
}

}  // namespace harnessfs::platform::ports
