#include <harnessfs/restore/restore.hpp>

namespace harnessfs::restore {

bool community_restore_control_contract() noexcept {
  return kMinimumCommunityTopology == 2 && kMaximumCommunityTopology == 4 &&
         kMetadataRpoTargetSeconds == 86'400;
}

}  // namespace harnessfs::restore
