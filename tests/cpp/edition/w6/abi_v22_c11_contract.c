#include <harnessfs/edition/w6/extension_v22.h>

_Static_assert(sizeof(hfs_edition_scale_counters_v22) == 80,
               "scale counters v22 size");
_Static_assert(sizeof(hfs_edition_geometry_v22) == 24,
               "geometry v22 size");
_Static_assert(sizeof(hfs_edition_request_v22) == 592,
               "edition request v22 size");
_Static_assert(sizeof(hfs_edition_decision_v22) == 96,
               "edition decision v22 size");

static int32_t decide_v22(void* context,
                          const hfs_edition_request_v22* request,
                          hfs_edition_decision_v22* decision) {
  const uint64_t* ceiling = (const uint64_t*)context;
  if (request == NULL || decision == NULL || ceiling == NULL) return -1;
  if (request->struct_size != HFS_EDITION_REQUEST_V22_SIZE ||
      request->abi_version != HFS_EDITION_EXTENSION_ABI_V22 ||
      decision->struct_size != HFS_EDITION_DECISION_V22_SIZE ||
      decision->abi_version != HFS_EDITION_EXTENSION_ABI_V22) {
    return -2;
  }
  if (request->counters.proposed_storage_nodes <= *ceiling) {
    decision->outcome = HFS_EDITION_V22_ADMITTED;
    decision->reason = HFS_EDITION_V22_REASON_NONE;
    decision->licensed_storage_node_ceiling = *ceiling;
    decision->licensed_cell_ceiling = UINT64_C(65536);
    decision->authorized_feature_mask = UINT64_C(0x0E3F);
    decision->entitlement_expires_at_unix_s = UINT64_C(2000000000);
  } else {
    decision->outcome = HFS_EDITION_V22_ENTERPRISE_REQUIRED;
    decision->reason = HFS_EDITION_V22_REASON_LICENSED_CEILING;
  }
  return 0;
}

int main(void) {
  uint64_t ceiling = (UINT64_C(1) << 32U);
  hfs_edition_extension_v22 ext = {0};
  hfs_edition_request_v22 req = {0};
  hfs_edition_decision_v22 dec = {0};

  ext.struct_size = HFS_EDITION_EXTENSION_V22_SIZE;
  ext.abi_version = HFS_EDITION_EXTENSION_ABI_V22;
  ext.context = &ceiling;
  ext.decide = decide_v22;

  req.struct_size = HFS_EDITION_REQUEST_V22_SIZE;
  req.abi_version = HFS_EDITION_EXTENSION_ABI_V22;
  req.operation = HFS_EDITION_OP_V22_JOIN;
  req.counters.current_storage_nodes = (UINT64_C(1) << 32U) - UINT64_C(1);
  req.counters.proposed_storage_nodes = (UINT64_C(1) << 32U);

  dec.struct_size = HFS_EDITION_DECISION_V22_SIZE;
  dec.abi_version = HFS_EDITION_EXTENSION_ABI_V22;

  if (ext.decide(ext.context, &req, &dec) != 0) return 1;
  if (dec.outcome != HFS_EDITION_V22_ADMITTED) return 1;
  if (dec.licensed_storage_node_ceiling != (UINT64_C(1) << 32U)) return 1;
  return 0;
}
