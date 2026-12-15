#ifndef HARNESSFS_EXTENSIONS_CONTROL_EXTENSION_H
#define HARNESSFS_EXTENSIONS_CONTROL_EXTENSION_H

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

/*
 * Stable, allocation-free control/placement extension ABI.
 *
 * The caller owns requests and results.  An extension may retain neither.
 * The descriptor is copied at registration; its context remains borrowed until
 * hfs_control_extension_unregister_v1 returns.  Calls are synchronous and no
 * C++ exception unwinding, allocator ownership, or independently authoritative
 * decision may cross this boundary; errors must be returned via int32_t.
 */
#define HFS_CONTROL_EXTENSION_ABI_V1 UINT32_C(0x00010000)
#define HFS_CONTROL_MAX_QUEUE_CANDIDATES_V1 UINT32_C(64)
#define HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1 UINT32_C(6)
#define HFS_CONTROL_MAX_IDENTITY_BYTES_V1 UINT32_C(128)
#define HFS_CONTROL_MAX_WORK_BUDGET_V1 UINT32_C(4096)
#define HFS_CONTROL_MAX_CALL_NANOSECONDS_V1 UINT64_C(10000000)

typedef int32_t hfs_control_extension_status_v1;
#define HFS_CONTROL_EXTENSION_OK INT32_C(0)
#define HFS_CONTROL_EXTENSION_INVALID_ARGUMENT INT32_C(1)
#define HFS_CONTROL_EXTENSION_INCOMPATIBLE INT32_C(2)
#define HFS_CONTROL_EXTENSION_ALREADY_REGISTERED INT32_C(3)
#define HFS_CONTROL_EXTENSION_NOT_REGISTERED INT32_C(4)
#define HFS_CONTROL_EXTENSION_BUSY INT32_C(5)

typedef uint32_t hfs_control_schedule_outcome_v1;
#define HFS_CONTROL_SCHEDULE_SELECTED UINT32_C(1)
#define HFS_CONTROL_SCHEDULE_NO_WORK UINT32_C(2)

typedef uint32_t hfs_control_queue_flags_v1;
#define HFS_CONTROL_QUEUE_CANCELLED UINT32_C(1)

typedef struct hfs_control_queue_candidate_v1 {
  uint64_t ticket;
  uint64_t enqueue_sequence;
  uint64_t fencing_epoch;
  uint32_t credit_cost;
  hfs_control_queue_flags_v1 flags;
} hfs_control_queue_candidate_v1;

typedef struct hfs_control_schedule_request_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t candidate_count;
  uint32_t reserved0;
  uint64_t current_fencing_epoch;
  uint64_t available_credits;
  hfs_control_queue_candidate_v1
      candidates[HFS_CONTROL_MAX_QUEUE_CANDIDATES_V1];
  uint8_t reserved[32];
} hfs_control_schedule_request_v1;

typedef struct hfs_control_schedule_result_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  hfs_control_schedule_outcome_v1 outcome;
  uint32_t selected_index;
  uint32_t work_used;
  uint32_t reserved0;
  uint64_t selected_ticket;
  uint64_t selected_enqueue_sequence;
  uint8_t reserved[32];
} hfs_control_schedule_result_v1;

typedef struct hfs_control_placement_request_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t pg_index;
  uint32_t target_capacity;
  uint64_t map_generation;
  uint8_t map_identity[32];
  uint8_t reserved[32];
} hfs_control_placement_request_v1;

typedef struct hfs_control_placement_target_v1 {
  uint32_t node_identity_length;
  uint32_t device_identity_length;
  uint32_t shard_index;
  uint32_t reserved0;
  uint8_t node_identity[HFS_CONTROL_MAX_IDENTITY_BYTES_V1];
  uint8_t device_identity[HFS_CONTROL_MAX_IDENTITY_BYTES_V1];
} hfs_control_placement_target_v1;

typedef struct hfs_control_placement_result_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t pg_index;
  uint32_t target_count;
  uint32_t work_used;
  uint32_t reserved0;
  uint64_t shard_capacity_bytes;
  hfs_control_placement_target_v1
      targets[HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1];
  uint8_t reserved[32];
} hfs_control_placement_result_v1;

typedef int32_t (*hfs_control_schedule_v1_fn)(
    void* context, const hfs_control_schedule_request_v1* request,
    hfs_control_schedule_result_v1* result);
typedef int32_t (*hfs_control_placement_lookup_v1_fn)(
    void* context, const hfs_control_placement_request_v1* request,
    hfs_control_placement_result_v1* result);

typedef struct hfs_control_extension_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t flags;
  uint32_t control_work_budget;
  uint32_t placement_work_budget;
  uint32_t reserved0;
  uint64_t maximum_call_nanoseconds;
  void* context;
  hfs_control_schedule_v1_fn schedule;
  hfs_control_placement_lookup_v1_fn placement_lookup;
  uint8_t reserved[32];
} hfs_control_extension_v1;

typedef struct hfs_control_extension_handle_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t generation;
  uint8_t reserved[16];
} hfs_control_extension_handle_v1;

#define HFS_CONTROL_QUEUE_CANDIDATE_V1_SIZE \
  ((uint32_t)sizeof(hfs_control_queue_candidate_v1))
#define HFS_CONTROL_SCHEDULE_REQUEST_V1_SIZE \
  ((uint32_t)sizeof(hfs_control_schedule_request_v1))
#define HFS_CONTROL_SCHEDULE_RESULT_V1_SIZE \
  ((uint32_t)sizeof(hfs_control_schedule_result_v1))
#define HFS_CONTROL_PLACEMENT_REQUEST_V1_SIZE \
  ((uint32_t)sizeof(hfs_control_placement_request_v1))
#define HFS_CONTROL_PLACEMENT_TARGET_V1_SIZE \
  ((uint32_t)sizeof(hfs_control_placement_target_v1))
#define HFS_CONTROL_PLACEMENT_RESULT_V1_SIZE \
  ((uint32_t)sizeof(hfs_control_placement_result_v1))
#define HFS_CONTROL_EXTENSION_V1_SIZE \
  ((uint32_t)sizeof(hfs_control_extension_v1))
#define HFS_CONTROL_EXTENSION_HANDLE_V1_SIZE \
  ((uint32_t)sizeof(hfs_control_extension_handle_v1))

HFS_STATIC_ASSERT(sizeof(hfs_control_queue_candidate_v1) == 32,
                  "hfs_control_queue_candidate_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_control_schedule_request_v1) == 2112,
                  "hfs_control_schedule_request_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_control_schedule_result_v1) == 72,
                  "hfs_control_schedule_result_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_control_placement_request_v1) == 88,
                  "hfs_control_placement_request_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_control_placement_target_v1) == 272,
                  "hfs_control_placement_target_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_control_placement_result_v1) == 1696,
                  "hfs_control_placement_result_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_control_extension_v1) ==
                      (32 + 3 * sizeof(void*) + 32),
                  "hfs_control_extension_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_control_extension_handle_v1) == 32,
                  "hfs_control_extension_handle_v1 size mismatch");

/* On every registration failure, handle is initialized with generation zero. */
hfs_control_extension_status_v1 hfs_control_extension_register_v1(
    const hfs_control_extension_v1* extension,
    hfs_control_extension_handle_v1* handle);

/* Waits for all borrowed-context calls to finish before returning success. */
hfs_control_extension_status_v1 hfs_control_extension_unregister_v1(
    const hfs_control_extension_handle_v1* handle);

#ifdef __cplusplus
}
#endif

#endif
