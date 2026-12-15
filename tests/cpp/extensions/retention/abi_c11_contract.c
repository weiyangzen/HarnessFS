#include <harnessfs/extensions/retention/extension.h>

_Static_assert(sizeof(hfs_retention_request_v2) == 208, "request v2 size");
_Static_assert(sizeof(hfs_retention_decision_v2) == 64, "decision v2 size");
_Static_assert(sizeof(hfs_retention_handle_v2) == 32, "handle v2 size");

static int32_t hold_hook(void* context, const hfs_retention_request_v2* req,
                         hfs_retention_decision_v2* dec) {
  (void)context;
  if (req->struct_size != HFS_RETENTION_REQUEST_V2_SIZE ||
      req->abi_version != HFS_RETENTION_POLICY_ABI_V2) {
    return -1;
  }
  dec->outcome = HFS_RETENTION_OUTCOME_HOLD;
  dec->reason = HFS_RETENTION_REASON_LEGAL_HOLD;
  dec->hold_until_ns = req->hold_until_ns;
  dec->policy_epoch = req->topology_epoch;
  return 0;
}

int main(void) {
  hfs_retention_policy_v2 policy = {0};
  hfs_retention_handle_v2 handle = {0};
  policy.struct_size = HFS_RETENTION_POLICY_V2_SIZE;
  policy.abi_version = HFS_RETENTION_POLICY_ABI_V2;
  policy.maximum_call_nanoseconds = HFS_RETENTION_MAX_CALL_NANOSECONDS_V2;
  policy.evaluate = hold_hook;
  handle.struct_size = HFS_RETENTION_HANDLE_V2_SIZE;
  handle.abi_version = HFS_RETENTION_POLICY_ABI_V2;
  return (policy.struct_size == sizeof(policy) &&
          handle.struct_size == sizeof(handle))
             ? 0
             : 1;
}
