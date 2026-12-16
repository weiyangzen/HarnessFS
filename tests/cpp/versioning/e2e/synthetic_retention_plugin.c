#include <harnessfs/extensions/loader/plugin_abi_v2.h>
#include <harnessfs/extensions/retention/extension.h>

#include <stddef.h>
#include <stdint.h>

static int32_t ver007_legal_hold_evaluate(
    void* context, const hfs_retention_request_v2* request,
    hfs_retention_decision_v2* decision) {
  (void)context;
  if (request == NULL || decision == NULL) return -1;
  if (request->struct_size != HFS_RETENTION_REQUEST_V2_SIZE ||
      request->abi_version != HFS_RETENTION_POLICY_ABI_V2) {
    return -2;
  }
  if (request->operation != HFS_RETENTION_OP_PRUNE_VERSIONS) {
    decision->outcome = HFS_RETENTION_OUTCOME_ALLOW;
    decision->reason = HFS_RETENTION_REASON_CONTINUITY_LAW;
    decision->hold_until_ns = 0;
    decision->policy_epoch = request->topology_epoch;
    return 0;
  }
  decision->outcome = HFS_RETENTION_OUTCOME_HOLD;
  decision->reason = HFS_RETENTION_REASON_LEGAL_HOLD;
  decision->hold_until_ns =
      request->hold_until_ns != 0 ? request->hold_until_ns : (request->current_ns + UINT64_C(86400000000000));
  decision->policy_epoch = request->topology_epoch;
  return 0;
}

static const hfs_retention_policy_v2 kVer007SyntheticRetentionPolicy = {
    HFS_RETENTION_POLICY_V2_SIZE,
    HFS_RETENTION_POLICY_ABI_V2,
    0,
    0,
    HFS_RETENTION_MAX_CALL_NANOSECONDS_V2,
    NULL,
    ver007_legal_hold_evaluate,
    {0},
};

int32_t hfs_extension_query_v2(hfs_extension_kind_v2 requested_kind,
                               hfs_extension_plugin_manifest_v2* out_manifest) {
  if (out_manifest == NULL ||
      out_manifest->struct_size != HFS_EXTENSION_PLUGIN_MANIFEST_V2_SIZE ||
      out_manifest->abi_version != HFS_EXTENSION_PLUGIN_ABI_V2) {
    return -1;
  }
  if (requested_kind != HFS_EXTENSION_KIND_RETENTION_V2) {
    return -2;
  }
  out_manifest->kind = HFS_EXTENSION_KIND_RETENTION_V2;
  out_manifest->flags = 0;
  out_manifest->descriptor_size = HFS_RETENTION_POLICY_V2_SIZE;
  out_manifest->reserved0 = 0;
  out_manifest->descriptor = &kVer007SyntheticRetentionPolicy;
  return 0;
}
