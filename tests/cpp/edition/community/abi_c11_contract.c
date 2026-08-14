#include <harnessfs/edition/extension.h>

static int32_t decide(void* context, const hfs_edition_request_v1* request,
                      hfs_edition_extension_decision_v1* decision) {
  (void)context;
  if (request->abi_version != HFS_EDITION_EXTENSION_ABI_V1) return -1;
  decision->outcome = HFS_EDITION_EXTENSION_ENTERPRISE_REQUIRED;
  return 0;
}

int main(void) {
  hfs_edition_extension_v1 extension = {0};
  extension.struct_size = HFS_EDITION_EXTENSION_V1_SIZE;
  extension.abi_version = HFS_EDITION_EXTENSION_ABI_V1;
  extension.decide = decide;
  return extension.struct_size == sizeof(extension) ? 0 : 1;
}
