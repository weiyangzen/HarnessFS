#include "compatibility/community_upgrade.hpp"

namespace harnessfs::upgrade {

// This link anchor keeps the coordinator a separately consumable control-plane
// module. Daemon integration supplies durable RecordStore and ClusterPort
// implementations; neither storage mutation nor format authority lives here.
bool community_upgrade_control_contract() noexcept {
  return supported_source(kPreviousMinor) &&
         supported_target(kCurrentMinor) &&
         understood_format_features(kPreviousMinor) == 0 &&
         understood_format_features(kCurrentMinor) == kCurrentFormatFeature;
}

}  // namespace harnessfs::upgrade
