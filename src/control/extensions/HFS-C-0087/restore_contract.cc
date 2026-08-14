#include <harnessfs/restore/restore.hpp>

namespace harnessfs::restore {

// Daemon adapters link this module to pin the Community topology and release
// RPO constants to the same implementation used by the restore coordinator.
bool community_restore_control_contract() noexcept {
  return kMinimumCommunityTopology == 2 && kMaximumCommunityTopology == 4 &&
         kMetadataRpoTargetSeconds == 86'400;
}

}  // namespace harnessfs::restore
