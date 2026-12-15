#ifndef HARNESSFS_EXTENSIONS_IO_EXTENSION_H
#define HARNESSFS_EXTENSIONS_IO_EXTENSION_H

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
 * Stable, synchronous data-I/O extension ABI.
 *
 * Every pointer is borrowed for one call.  An extension must not retain a
 * pointer, publish data, expose read bytes, create a process, call a Community
 * verifier, or manufacture a durability receipt.  Mutable buffers are bounded
 * scratch owned by the Community dispatcher.  Only a candidate written into
 * that scratch crosses back to the Community verification and durability
 * path.  No allocator, callback, C++ object, exception unwinding, file
 * descriptor, key, socket, or endpoint crosses this boundary; errors must be
 * reported strictly via int32_t call status codes.
 */
#define HFS_IO_EXTENSION_ABI_V1 UINT32_C(0x00010000)
#define HFS_IO_MAX_BUFFERS_V1 UINT32_C(6)
#define HFS_IO_DIGEST_BYTES_V1 UINT32_C(32)

typedef uint32_t hfs_io_hook_v1;
#define HFS_IO_HOOK_SUBMISSION UINT32_C(1)
#define HFS_IO_HOOK_BUFFER UINT32_C(2)
#define HFS_IO_HOOK_VERIFIED_READ UINT32_C(3)
#define HFS_IO_HOOK_EC_OPERATION UINT32_C(4)

typedef uint32_t hfs_io_ec_mode_v1;
#define HFS_IO_EC_NONE UINT32_C(0)
#define HFS_IO_EC_ENCODE UINT32_C(1)
#define HFS_IO_EC_DECODE UINT32_C(2)

typedef uint32_t hfs_io_extension_outcome_v1;
#define HFS_IO_EXTENSION_CANDIDATE UINT32_C(1)

/* A nonzero call status never authorizes use of scratch bytes. */
#define HFS_IO_EXTENSION_CALL_OK INT32_C(0)
#define HFS_IO_EXTENSION_CALL_UNAVAILABLE INT32_C(1)
#define HFS_IO_EXTENSION_CALL_FAILED INT32_C(2)
#define HFS_IO_EXTENSION_CALL_PANICKED INT32_C(3)

typedef struct hfs_io_contract_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t operation_id;
  uint64_t logical_length;
  /* Community-selected payload digest and canonical full-receipt digest. */
  uint8_t payload_checksum[HFS_IO_DIGEST_BYTES_V1];
  uint8_t receipt_digest[HFS_IO_DIGEST_BYTES_V1];
  uint64_t deadline_ns;
  uint64_t timeout_ns;
  uint64_t cancellation_token;
  uint64_t cancellation_generation;
  uint64_t allocation_limit_bytes;
  uint64_t physical_io_limit_bytes;
  /* Maximum physical/logical ratio in parts per million. */
  uint32_t amplification_limit_ppm;
  uint32_t retry_attempt;
  uint32_t retry_limit;
  uint32_t cancelled;
  uint8_t reserved[32];
} hfs_io_contract_v1;

typedef struct hfs_io_const_buffer_v1 {
  const uint8_t* data;
  uint64_t length;
} hfs_io_const_buffer_v1;

typedef struct hfs_io_mutable_buffer_v1 {
  uint8_t* data;
  uint64_t capacity;
} hfs_io_mutable_buffer_v1;

typedef struct hfs_io_request_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  hfs_io_hook_v1 hook;
  uint32_t flags;
  hfs_io_contract_v1 contract;
  uint32_t input_count;
  uint32_t output_count;
  hfs_io_const_buffer_v1 inputs[HFS_IO_MAX_BUFFERS_V1];
  hfs_io_mutable_buffer_v1 outputs[HFS_IO_MAX_BUFFERS_V1];
  hfs_io_ec_mode_v1 ec_mode;
  uint32_t ec_matrix_id;
  uint32_t ec_data_shards;
  uint32_t ec_parity_shards;
  uint32_t ec_missing_mask;
  uint32_t reserved0;
  uint8_t reserved[32];
} hfs_io_request_v1;

typedef struct hfs_io_response_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  hfs_io_extension_outcome_v1 outcome;
  uint32_t flags;
  hfs_io_contract_v1 contract;
  uint64_t input_bytes_consumed;
  uint32_t output_count;
  uint32_t reserved0;
  uint64_t output_lengths[HFS_IO_MAX_BUFFERS_V1];
  uint64_t allocated_bytes;
  uint64_t physical_io_bytes;
  uint32_t advice[4];
  uint8_t reserved[32];
} hfs_io_response_v1;

typedef int32_t (*hfs_io_hook_v1_fn)(void* context,
                                     const hfs_io_request_v1* request,
                                     hfs_io_response_v1* response);

typedef struct hfs_io_extension_v1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t flags;
  uint32_t reserved0;
  void* context;
  hfs_io_hook_v1_fn submission;
  hfs_io_hook_v1_fn buffer;
  hfs_io_hook_v1_fn verified_read;
  hfs_io_hook_v1_fn ec_operation;
  uint8_t reserved[32];
} hfs_io_extension_v1;

#define HFS_IO_CONTRACT_V1_SIZE ((uint32_t)sizeof(hfs_io_contract_v1))
#define HFS_IO_REQUEST_V1_SIZE ((uint32_t)sizeof(hfs_io_request_v1))
#define HFS_IO_RESPONSE_V1_SIZE ((uint32_t)sizeof(hfs_io_response_v1))
#define HFS_IO_EXTENSION_V1_SIZE ((uint32_t)sizeof(hfs_io_extension_v1))

HFS_STATIC_ASSERT(sizeof(hfs_io_contract_v1) == 184,
                  "hfs_io_contract_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_io_request_v1) == (360 + 12 * sizeof(void*)),
                  "hfs_io_request_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_io_response_v1) == 328,
                  "hfs_io_response_v1 size mismatch");
HFS_STATIC_ASSERT(sizeof(hfs_io_extension_v1) == (16 + 5 * sizeof(void*) + 32),
                  "hfs_io_extension_v1 size mismatch");

#ifdef __cplusplus
}
#endif

#endif
