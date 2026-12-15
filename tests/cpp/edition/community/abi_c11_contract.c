#include <harnessfs/edition/extension.h>

_Static_assert(sizeof(hfs_edition_request_v1) == 336,
               "edition request v1 size");
_Static_assert(sizeof(hfs_edition_extension_decision_v1) == 56,
               "edition decision v1 size");
_Static_assert(sizeof(hfs_retention_request_v2) == 208,
               "retention request v2 size");
_Static_assert(sizeof(hfs_retention_decision_v2) == 64,
               "retention decision v2 size");

static int32_t decide(void* context, const hfs_edition_request_v1* request,
                      hfs_edition_extension_decision_v1* decision) {
  (void)context;
  if (request->abi_version != HFS_EDITION_EXTENSION_ABI_V1) return -1;
  decision->outcome = HFS_EDITION_EXTENSION_ENTERPRISE_REQUIRED;
  return 0;
}

int main(void) {
  hfs_edition_extension_v1 extension = {0};
  hfs_retention_policy_v2 retention = {0};
  extension.struct_size = HFS_EDITION_EXTENSION_V1_SIZE;
  extension.abi_version = HFS_EDITION_EXTENSION_ABI_V1;
  extension.decide = decide;
  retention.struct_size = HFS_RETENTION_POLICY_V2_SIZE;
  retention.abi_version = HFS_RETENTION_POLICY_ABI_V2;
  return (extension.struct_size == sizeof(extension) &&
          retention.struct_size == sizeof(retention))
             ? 0
             : 1;
}
