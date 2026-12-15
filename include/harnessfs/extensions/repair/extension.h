#ifndef HARNESSFS_EXTENSIONS_REPAIR_EXTENSION_H
#define HARNESSFS_EXTENSIONS_REPAIR_EXTENSION_H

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
 * Stable, allocation-free repair scheduler advisory ABI.
 *
 * Every pointer is borrowed only for the synchronous call in which it is
 * supplied. An extension must not retain it. The host copies the descriptor
 * and retains context before the descriptor's storage may be released. The
 * host serializes calls for one context and calls release only after the last
 * call returns. Callbacks MUST NOT unwind exceptions across this C ABI boundary;
 * a callback returns zero on success and nonzero to select the Community
 * policy. Resource leases are valid only for the surrounding dispatcher call
 * and confer no direct I/O authority.
 *
 * Extensions receive no executor, journal, verification object, publication
 * reserve, allocator, or mutation authority. All output is advisory and is
 * validated and bounded again by the Community dispatcher.
 */
#define HFS_REPAIR_EXTENSION_ABI_V1 UINT32_C(0x00010000)
#define HFS_REPAIR_PARTS_PER_MILLION UINT32_C(1000000)

typedef uint32_t hfs_repair_phase_v1;
#define HFS_REPAIR_PHASE_PENDING UINT32_C(1)
#define HFS_REPAIR_PHASE_RECONSTRUCTED UINT32_C(2)
#define HFS_REPAIR_PHASE_SEALED UINT32_C(3)
#define HFS_REPAIR_PHASE_COMMITTED UINT32_C(4)
#define HFS_REPAIR_PHASE_STOPPED UINT32_C(5)

typedef uint32_t hfs_repair_progress_outcome_v1;
#define HFS_REPAIR_PROGRESS_WAITING UINT32_C(1)
#define HFS_REPAIR_PROGRESS_ADVANCED UINT32_C(2)
#define HFS_REPAIR_PROGRESS_EXECUTOR_FAILED UINT32_C(3)

typedef struct hfs_repair_priority_candidate_v1 {
  uint64_t operation_id;
  uint64_t estimated_bytes;
  uint64_t estimated_read_bytes;
  uint64_t estimated_write_bytes;
  uint64_t estimated_inflight_bytes;
  uint32_t estimated_read_ios;
  uint32_t estimated_write_ios;
  uint32_t estimated_concurrency;
  uint32_t community_rank;
  uint8_t reserved[32];
} hfs_repair_priority_candidate_v1;

typedef struct hfs_repair_priority_request_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t request_sequence;
  uint64_t scheduler_epoch;
  uint32_t cancel_requested;
  uint32_t candidate_count;
  const hfs_repair_priority_candidate_v1* candidates;
  uint8_t reserved[32];
} hfs_repair_priority_request_v1;

typedef struct hfs_repair_priority_response_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t request_sequence;
  uint64_t scheduler_epoch;
  uint64_t preferred_operation_id;
  uint8_t reserved[32];
} hfs_repair_priority_response_v1;

/* Every maximum below already excludes publication-reserved capacity. */
typedef struct hfs_repair_resource_request_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t request_sequence;
  uint64_t scheduler_epoch;
  uint32_t cancel_requested;
  uint32_t maximum_additional_concurrency;
  uint64_t maximum_bytes;
  uint64_t maximum_read_ios;
  uint64_t maximum_write_ios;
  uint64_t maximum_inflight_bytes;
  uint64_t maximum_urgent_repair_bytes;
  uint8_t reserved[32];
} hfs_repair_resource_request_v1;

typedef struct hfs_repair_resource_lease_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t request_sequence;
  uint64_t scheduler_epoch;
  uint32_t additional_concurrency;
  uint32_t reserved0;
  uint64_t bytes;
  uint64_t read_ios;
  uint64_t write_ios;
  uint64_t inflight_bytes;
  uint64_t urgent_repair_bytes;
  uint8_t reserved[32];
} hfs_repair_resource_lease_v1;

typedef struct hfs_repair_foreground_p99_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t request_sequence;
  uint64_t scheduler_epoch;
  uint32_t cancel_requested;
  uint32_t community_repair_share_parts_per_million;
  uint64_t sample_count;
  uint64_t p50_nanoseconds;
  uint64_t p95_nanoseconds;
  uint64_t p99_nanoseconds;
  uint64_t backoff_guard_nanoseconds;
  uint64_t admission_threshold_nanoseconds;
  uint8_t reserved[32];
} hfs_repair_foreground_p99_v1;

typedef struct hfs_repair_foreground_p99_response_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t request_sequence;
  uint64_t scheduler_epoch;
  uint32_t requested_repair_share_parts_per_million;
  uint32_t reserved0;
  uint8_t reserved[32];
} hfs_repair_foreground_p99_response_v1;

/* Progress is a host-produced notification. There is deliberately no output. */
typedef struct hfs_repair_progress_event_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t request_sequence;
  uint64_t scheduler_epoch;
  uint64_t operation_id;
  uint64_t durable_budget_sequence;
  uint32_t cancel_requested;
  hfs_repair_progress_outcome_v1 outcome;
  hfs_repair_phase_v1 phase;
  uint32_t verification_complete;
  uint64_t charged_bytes;
  uint64_t charged_read_bytes;
  uint64_t charged_write_bytes;
  uint8_t reserved[32];
} hfs_repair_progress_event_v1;

typedef int32_t (*hfs_repair_context_retain_v1_fn)(void* context);
typedef void (*hfs_repair_context_release_v1_fn)(void* context);
typedef int32_t (*hfs_repair_prioritize_v1_fn)(
    void* context, const hfs_repair_priority_request_v1* request,
    hfs_repair_priority_response_v1* response);
typedef int32_t (*hfs_repair_acquire_resources_v1_fn)(
    void* context, const hfs_repair_resource_request_v1* request,
    hfs_repair_resource_lease_v1* lease);
typedef int32_t (*hfs_repair_observe_progress_v1_fn)(
    void* context, const hfs_repair_progress_event_v1* event);
typedef int32_t (*hfs_repair_foreground_p99_v1_fn)(
    void* context, const hfs_repair_foreground_p99_v1* feedback,
    hfs_repair_foreground_p99_response_v1* response);

typedef struct hfs_repair_extension_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t flags;
  uint32_t reserved0;
  void* context;
  hfs_repair_context_retain_v1_fn retain;
  hfs_repair_context_release_v1_fn release;
  hfs_repair_prioritize_v1_fn prioritize;
  hfs_repair_acquire_resources_v1_fn acquire_resources;
  hfs_repair_observe_progress_v1_fn observe_progress;
  hfs_repair_foreground_p99_v1_fn foreground_p99;
  uint8_t reserved[64];
} hfs_repair_extension_v1;

#define HFS_REPAIR_PRIORITY_REQUEST_V1_SIZE \
  ((uint32_t)sizeof(hfs_repair_priority_request_v1))
#define HFS_REPAIR_PRIORITY_RESPONSE_V1_SIZE \
  ((uint32_t)sizeof(hfs_repair_priority_response_v1))
#define HFS_REPAIR_RESOURCE_REQUEST_V1_SIZE \
  ((uint32_t)sizeof(hfs_repair_resource_request_v1))
#define HFS_REPAIR_RESOURCE_LEASE_V1_SIZE \
  ((uint32_t)sizeof(hfs_repair_resource_lease_v1))
#define HFS_REPAIR_FOREGROUND_P99_V1_SIZE \
  ((uint32_t)sizeof(hfs_repair_foreground_p99_v1))
#define HFS_REPAIR_FOREGROUND_P99_RESPONSE_V1_SIZE \
  ((uint32_t)sizeof(hfs_repair_foreground_p99_response_v1))
#define HFS_REPAIR_PROGRESS_EVENT_V1_SIZE \
  ((uint32_t)sizeof(hfs_repair_progress_event_v1))
#define HFS_REPAIR_EXTENSION_V1_SIZE \
  ((uint32_t)sizeof(hfs_repair_extension_v1))

HFS_STATIC_ASSERT(sizeof(hfs_repair_priority_candidate_v1) == 88,
                  "hfs_repair_priority_candidate_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_repair_priority_request_v1) ==
                      (64 + sizeof(void*)),
                  "hfs_repair_priority_request_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_repair_priority_response_v1) == 64,
                  "hfs_repair_priority_response_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_repair_resource_request_v1) == 104,
                  "hfs_repair_resource_request_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_repair_resource_lease_v1) == 104,
                  "hfs_repair_resource_lease_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_repair_foreground_p99_v1) == 112,
                  "hfs_repair_foreground_p99_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_repair_foreground_p99_response_v1) == 64,
                  "hfs_repair_foreground_p99_response_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_repair_progress_event_v1) == 112,
                  "hfs_repair_progress_event_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_repair_extension_v1) ==
                      (16 + 7 * sizeof(void*) + 64),
                  "hfs_repair_extension_v1 size mismatch");

#ifdef __cplusplus
}
#endif

#endif
