#include <harnessfs/extensions/control/extension.h>
#include <harnessfs/extensions/io/extension.h>
#include <harnessfs/extensions/loader/plugin_abi_v2.h>
#include <harnessfs/extensions/retention/extension.h>

#include <stdio.h>
#include <stdlib.h>

#if defined(__GNUC__) || defined(__clang__)
__attribute__((constructor)) static void hfs_test_plugin_ctor(void) {
  const char* marker = getenv("HFS_TEST_PLUGIN_CTOR_MARKER");
  if (marker != NULL && marker[0] != '\0') {
    FILE* f = fopen(marker, "ab");
    if (f != NULL) { fputc('1', f); fclose(f); }
  }
}
#endif

static int32_t plugin_schedule(void* ctx, const hfs_control_schedule_request_v1* req,
                               hfs_control_schedule_result_v1* res) {
  (void)ctx;
  if (req->abi_version != HFS_CONTROL_EXTENSION_ABI_V1) return -1;
  res->work_used = 1;
  uint32_t chosen = UINT32_MAX;
  for (uint32_t i = 0; i < req->candidate_count; ++i) {
    const hfs_control_queue_candidate_v1* c = &req->candidates[i];
    if ((c->flags & HFS_CONTROL_QUEUE_CANCELLED) != 0 ||
        c->fencing_epoch != req->current_fencing_epoch || c->ticket == 0 ||
        c->enqueue_sequence == 0 || c->credit_cost > req->available_credits) continue;
    if (chosen == UINT32_MAX || c->enqueue_sequence > req->candidates[chosen].enqueue_sequence) {
      chosen = i;
    }
  }
  if (chosen == UINT32_MAX) {
    res->outcome = HFS_CONTROL_SCHEDULE_NO_WORK;
    res->selected_index = UINT32_MAX;
    return 0;
  }
  res->outcome = HFS_CONTROL_SCHEDULE_SELECTED;
  res->selected_index = chosen;
  res->selected_ticket = req->candidates[chosen].ticket;
  res->selected_enqueue_sequence = req->candidates[chosen].enqueue_sequence;
  return 0;
}

static int32_t plugin_retention(void* ctx, const hfs_retention_request_v2* req,
                                hfs_retention_decision_v2* dec) {
  (void)ctx;
  if (req->abi_version != HFS_RETENTION_POLICY_ABI_V2) return -1;
  dec->outcome = HFS_RETENTION_OUTCOME_HOLD;
  dec->reason = HFS_RETENTION_REASON_LEGAL_HOLD;
  dec->hold_until_ns = req->hold_until_ns;
  dec->policy_epoch = req->topology_epoch;
  return 0;
}

static const hfs_control_extension_v1 kControlExt = {
    HFS_CONTROL_EXTENSION_V1_SIZE, HFS_CONTROL_EXTENSION_ABI_V1, 0, 4, 0, 0,
    HFS_CONTROL_MAX_CALL_NANOSECONDS_V1, NULL, plugin_schedule, NULL, {0}};
static const hfs_retention_policy_v2 kRetentionExt = {
    HFS_RETENTION_POLICY_V2_SIZE, HFS_RETENTION_POLICY_ABI_V2, 0, 0,
    HFS_RETENTION_MAX_CALL_NANOSECONDS_V2, NULL, plugin_retention, {0}};
static const hfs_io_extension_v1 kBadSizeIoExt = {
    HFS_IO_EXTENSION_V1_SIZE + 16U, HFS_IO_EXTENSION_ABI_V1, 0, 0,
    NULL, NULL, NULL, NULL, NULL, {0}};

int32_t hfs_extension_query_v2(hfs_extension_kind_v2 requested_kind,
                               hfs_extension_plugin_manifest_v2* out_manifest) {
  if (out_manifest == NULL || out_manifest->struct_size != HFS_EXTENSION_PLUGIN_MANIFEST_V2_SIZE ||
      out_manifest->abi_version != HFS_EXTENSION_PLUGIN_ABI_V2) return -1;
  out_manifest->kind = requested_kind;
  out_manifest->flags = 0;
  out_manifest->reserved0 = 0;
  if (requested_kind == HFS_EXTENSION_KIND_CONTROL_V1) {
    out_manifest->descriptor_size = HFS_CONTROL_EXTENSION_V1_SIZE;
    out_manifest->descriptor = &kControlExt;
    return 0;
  }
  if (requested_kind == HFS_EXTENSION_KIND_RETENTION_V2) {
    out_manifest->descriptor_size = HFS_RETENTION_POLICY_V2_SIZE;
    out_manifest->descriptor = &kRetentionExt;
    return 0;
  }
  if (requested_kind == HFS_EXTENSION_KIND_IO_V1) {
    out_manifest->descriptor_size = HFS_IO_EXTENSION_V1_SIZE;
    out_manifest->descriptor = &kBadSizeIoExt;
    return 0;
  }
  return -2;
}
