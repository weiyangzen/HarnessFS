#include "../../compatibility/community_upgrade.hpp"

namespace harnessfs::upgrade {

bool community_upgrade_control_contract() noexcept {
  return supported_source(kPreviousMinor) && supported_target(kCurrentMinor) &&
         understood_format_features(kPreviousMinor) == 0 &&
         understood_format_features(kCurrentMinor) == kCurrentFormatFeature;
}

}  // namespace harnessfs::upgrade
