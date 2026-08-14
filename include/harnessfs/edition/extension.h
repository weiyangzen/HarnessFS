#ifndef HARNESSFS_EDITION_EXTENSION_H
#define HARNESSFS_EDITION_EXTENSION_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Public, allocation-free edition extension ABI.
 *
 * All calls are synchronous. The caller owns every object and the extension
 * must not retain any pointer after decide returns. No allocator, exception,
 * callback, key, verifier, or network service crosses this boundary.
 */
#define HFS_EDITION_EXTENSION_ABI_V1 UINT32_C(0x00010000)

typedef uint32_t hfs_edition_operation_v1;
#define HFS_EDITION_OPERATION_JOIN UINT32_C(1)
#define HFS_EDITION_OPERATION_REJOIN UINT32_C(2)
#define HFS_EDITION_OPERATION_REPLACE UINT32_C(3)
#define HFS_EDITION_OPERATION_ROLE_CONVERSION UINT32_C(4)
#define HFS_EDITION_OPERATION_REMOVE UINT32_C(5)

typedef uint32_t hfs_edition_extension_outcome_v1;
#define HFS_EDITION_EXTENSION_ADMITTED UINT32_C(1)
#define HFS_EDITION_EXTENSION_ENTERPRISE_REQUIRED UINT32_C(2)

typedef uint32_t hfs_edition_extension_reason_v1;
#define HFS_EDITION_EXTENSION_REASON_NONE UINT32_C(0)
#define HFS_EDITION_EXTENSION_REASON_ENTITLEMENT UINT32_C(1)
#define HFS_EDITION_EXTENSION_REASON_RELEASE_CEILING UINT32_C(2)

typedef struct hfs_edition_request_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  hfs_edition_operation_v1 operation;
  uint32_t current_storage_nodes;
  uint32_t proposed_storage_nodes;
  uint32_t net_expansion;
  uint32_t continuity_operation;
  uint32_t reserved0;
  uint64_t topology_epoch;
  uint32_t old_identity_length;
  uint32_t new_identity_length;
  uint8_t old_identity[128];
  uint8_t new_identity[128];
  uint8_t reserved[32];
} hfs_edition_request_v1;

typedef struct hfs_edition_extension_decision_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  hfs_edition_extension_outcome_v1 outcome;
  hfs_edition_extension_reason_v1 reason;
  uint32_t validated_storage_node_ceiling;
  uint32_t reserved0;
  uint8_t reserved[32];
} hfs_edition_extension_decision_v1;

typedef int32_t (*hfs_edition_decide_v1_fn)(
    void* context, const hfs_edition_request_v1* request,
    hfs_edition_extension_decision_v1* decision);

typedef struct hfs_edition_extension_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t flags;
  uint32_t reserved0;
  void* context;
  hfs_edition_decide_v1_fn decide;
  uint8_t reserved[32];
} hfs_edition_extension_v1;

#define HFS_EDITION_REQUEST_V1_SIZE ((uint32_t)sizeof(hfs_edition_request_v1))
#define HFS_EDITION_DECISION_V1_SIZE \
  ((uint32_t)sizeof(hfs_edition_extension_decision_v1))
#define HFS_EDITION_EXTENSION_V1_SIZE \
  ((uint32_t)sizeof(hfs_edition_extension_v1))

#ifdef __cplusplus
}
#endif

#endif
