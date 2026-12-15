#ifndef HARNESSFS_EXTENSIONS_RETENTION_EXTENSION_H
#define HARNESSFS_EXTENSIONS_RETENTION_EXTENSION_H

#include <stddef.h>
#include <stdint.h>

#ifndef HFS_STATIC_ASSERT
#ifdef __cplusplus
#define HFS_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define HFS_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Neutral, fail-safe C11 ABI v2 retention hook (no unwinding; no mutable metadata ptrs). */
#define HFS_RETENTION_POLICY_ABI_V2 UINT32_C(0x00020000)
#define HFS_RETENTION_MAX_CALL_NANOSECONDS_V2 UINT64_C(10000000)

typedef int32_t hfs_retention_status_v2;
#define HFS_RETENTION_OK INT32_C(0)
#define HFS_RETENTION_INVALID_ARGUMENT INT32_C(1)
#define HFS_RETENTION_INCOMPATIBLE INT32_C(2)
#define HFS_RETENTION_ALREADY_REGISTERED INT32_C(3)
#define HFS_RETENTION_NOT_REGISTERED INT32_C(4)
#define HFS_RETENTION_BUSY INT32_C(5)

typedef uint32_t hfs_retention_operation_v2;
#define HFS_RETENTION_OP_PRUNE_VERSIONS UINT32_C(1)
#define HFS_RETENTION_OP_CONTINUITY_READ UINT32_C(2)
#define HFS_RETENTION_OP_CONTINUITY_WRITE UINT32_C(3)
#define HFS_RETENTION_OP_CONTINUITY_REPAIR UINT32_C(4)
#define HFS_RETENTION_OP_CONTINUITY_REPLACE UINT32_C(5)

typedef uint32_t hfs_retention_entitlement_state_v2;
#define HFS_RETENTION_ENTITLEMENT_NONE UINT32_C(0)
#define HFS_RETENTION_ENTITLEMENT_ACTIVE UINT32_C(1)
#define HFS_RETENTION_ENTITLEMENT_EXPIRED UINT32_C(2)

typedef uint32_t hfs_retention_outcome_v2;
#define HFS_RETENTION_OUTCOME_ALLOW UINT32_C(1)
#define HFS_RETENTION_OUTCOME_HOLD UINT32_C(2)

typedef uint32_t hfs_retention_reason_v2;
#define HFS_RETENTION_REASON_NONE UINT32_C(0)
#define HFS_RETENTION_REASON_COMMUNITY_DEFAULT UINT32_C(1)
#define HFS_RETENTION_REASON_LEGAL_HOLD UINT32_C(2)
#define HFS_RETENTION_REASON_RETENTION_WINDOW UINT32_C(3)
#define HFS_RETENTION_REASON_CONTINUITY_LAW UINT32_C(4)
#define HFS_RETENTION_REASON_FAIL_SAFE_HOLD UINT32_C(5)

typedef struct hfs_retention_request_v2 {
  uint32_t struct_size, abi_version;
  hfs_retention_operation_v2 operation;
  hfs_retention_entitlement_state_v2 entitlement_state;
  uint64_t topology_epoch, retention_policy_id, ino, inode_gen, data_gen;
  uint64_t created_seq, created_ns, current_seq, current_ns, hold_until_ns;
  uint8_t origin_cluster_uuid[16], version_id[32], content_digest[32], reserved[32];
} hfs_retention_request_v2;

typedef struct hfs_retention_decision_v2 {
  uint32_t struct_size, abi_version;
  hfs_retention_outcome_v2 outcome;
  hfs_retention_reason_v2 reason;
  uint64_t hold_until_ns, policy_epoch;
  uint8_t reserved[32];
} hfs_retention_decision_v2;

typedef int32_t (*hfs_retention_evaluate_v2_fn)(
    void* context, const hfs_retention_request_v2* request,
    hfs_retention_decision_v2* decision);

typedef struct hfs_retention_policy_v2 {
  uint32_t struct_size, abi_version, flags, reserved0;
  uint64_t maximum_call_nanoseconds;
  void* context;
  hfs_retention_evaluate_v2_fn evaluate;
  uint8_t reserved[32];
} hfs_retention_policy_v2;

typedef struct hfs_retention_handle_v2 {
  uint32_t struct_size, abi_version;
  uint64_t generation;
  uint8_t reserved[16];
} hfs_retention_handle_v2;

#define HFS_RETENTION_REQUEST_V2_SIZE ((uint32_t)sizeof(hfs_retention_request_v2))
#define HFS_RETENTION_DECISION_V2_SIZE ((uint32_t)sizeof(hfs_retention_decision_v2))
#define HFS_RETENTION_POLICY_V2_SIZE ((uint32_t)sizeof(hfs_retention_policy_v2))
#define HFS_RETENTION_HANDLE_V2_SIZE ((uint32_t)sizeof(hfs_retention_handle_v2))

HFS_STATIC_ASSERT(sizeof(hfs_retention_request_v2) == 208, "request_v2 size");
HFS_STATIC_ASSERT(sizeof(hfs_retention_decision_v2) == 64, "decision_v2 size");
HFS_STATIC_ASSERT(sizeof(hfs_retention_policy_v2) == (24 + 2 * sizeof(void*) + 32), "policy_v2 size");
HFS_STATIC_ASSERT(sizeof(hfs_retention_handle_v2) == 32, "handle_v2 size");
HFS_STATIC_ASSERT(offsetof(hfs_retention_request_v2, reserved) == 176, "request_v2 reserved");

hfs_retention_status_v2 hfs_retention_policy_register_v2(
    const hfs_retention_policy_v2* policy, hfs_retention_handle_v2* handle);
hfs_retention_status_v2 hfs_retention_policy_unregister_v2(
    const hfs_retention_handle_v2* handle);

#ifdef __cplusplus
}
#endif
#endif
