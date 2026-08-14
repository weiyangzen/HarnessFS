#include <harnessfs/extensions/control/extension.h>

static int32_t schedule_hook(void* context,
                             const hfs_control_schedule_request_v1* request,
                             hfs_control_schedule_result_v1* result) {
  (void)context;
  if (request->abi_version != HFS_CONTROL_EXTENSION_ABI_V1) return -1;
  result->outcome = HFS_CONTROL_SCHEDULE_NO_WORK;
  result->selected_index = UINT32_MAX;
  return 0;
}

int main(void) {
  hfs_control_extension_v1 extension = {0};
  hfs_control_extension_handle_v1 handle = {0};
  extension.struct_size = HFS_CONTROL_EXTENSION_V1_SIZE;
  extension.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  extension.schedule = schedule_hook;
  handle.struct_size = HFS_CONTROL_EXTENSION_HANDLE_V1_SIZE;
  return extension.struct_size == sizeof(extension) &&
                 handle.struct_size == sizeof(handle)
             ? 0
             : 1;
}
