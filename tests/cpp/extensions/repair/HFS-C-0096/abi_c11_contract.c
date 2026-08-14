#include <harnessfs/extensions/repair/extension.h>

static int32_t retain(void* context) {
  (void)context;
  return 0;
}

static void release(void* context) { (void)context; }

static int32_t prioritize(void* context,
                          const hfs_repair_priority_request_v1* request,
                          hfs_repair_priority_response_v1* response) {
  (void)context;
  if (request->abi_version != HFS_REPAIR_EXTENSION_ABI_V1) return -1;
  if (request->candidate_count != 0) {
    response->preferred_operation_id = request->candidates[0].operation_id;
  }
  return 0;
}

static int32_t acquire(void* context,
                       const hfs_repair_resource_request_v1* request,
                       hfs_repair_resource_lease_v1* lease) {
  (void)context;
  lease->bytes = request->maximum_bytes;
  return 0;
}

static int32_t observe(void* context,
                       const hfs_repair_progress_event_v1* event) {
  (void)context;
  return event->struct_size == HFS_REPAIR_PROGRESS_EVENT_V1_SIZE ? 0 : -1;
}

static int32_t feedback(void* context,
                        const hfs_repair_foreground_p99_v1* input,
                        hfs_repair_foreground_p99_response_v1* output) {
  (void)context;
  output->requested_repair_share_parts_per_million =
      input->community_repair_share_parts_per_million;
  return 0;
}

int main(void) {
  hfs_repair_extension_v1 extension = {0};
  extension.struct_size = HFS_REPAIR_EXTENSION_V1_SIZE;
  extension.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
  extension.retain = retain;
  extension.release = release;
  extension.prioritize = prioritize;
  extension.acquire_resources = acquire;
  extension.observe_progress = observe;
  extension.foreground_p99 = feedback;
  return extension.struct_size == sizeof(extension) ? 0 : 1;
}
