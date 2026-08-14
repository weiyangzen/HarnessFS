#include "harnessfs/rpc/version/version.hpp"

#include <algorithm>

namespace harnessfs::rpc::version {

bool valid(Range range) noexcept {
  return range.minimum.major != 0 &&
         range.minimum.major == range.maximum.major &&
         range.minimum.minor <= range.maximum.minor;
}

bool contains(Range range, Version version) noexcept {
  return valid(range) && version.major == range.minimum.major &&
         version.minor >= range.minimum.minor &&
         version.minor <= range.maximum.minor;
}

NegotiationResult negotiate(Range local, Range peer) noexcept {
  if (!valid(local) || !valid(peer)) {
    return {std::nullopt, NegotiationErrc::invalid_range};
  }
  if (local.minimum.major != peer.minimum.major) {
    return {std::nullopt, NegotiationErrc::no_common_version};
  }
  const auto lowest = std::max(local.minimum.minor, peer.minimum.minor);
  const auto highest = std::min(local.maximum.minor, peer.maximum.minor);
  if (lowest > highest) {
    return {std::nullopt, NegotiationErrc::no_common_version};
  }
  return {Version{local.minimum.major, highest}, NegotiationErrc::none};
}

}  // namespace harnessfs::rpc::version
