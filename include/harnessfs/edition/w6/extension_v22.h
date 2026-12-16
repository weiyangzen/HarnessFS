#ifndef HARNESSFS_EDITION_W6_EXTENSION_V22_H
#define HARNESSFS_EDITION_W6_EXTENSION_V22_H

#include <stddef.h>
#include <stdint.h>

#include <harnessfs/edition/extension.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wave-6 v2.2 allocation-free paged scale-admission C11 ABI (PLT-018). */
#define HFS_EDITION_EXTENSION_ABI_V22 UINT32_C(0x00020002)

typedef uint32_t hfs_edition_operation_v22;
#define HFS_EDITION_OP_V22_JOIN UINT32_C(1)
#define HFS_EDITION_OP_V22_REJOIN UINT32_C(2)
#define HFS_EDITION_OP_V22_REPLACE UINT32_C(3)
#define HFS_EDITION_OP_V22_ROLE_CONVERSION UINT32_C(4)
#define HFS_EDITION_OP_V22_REMOVE UINT32_C(5)
#define HFS_EDITION_OP_V22_SHRINK_DECOMMISSION UINT32_C(6)
#define HFS_EDITION_OP_V22_EVACUATE UINT32_C(7)
#define HFS_EDITION_OP_V22_ONLINE_REPAIR_SCRUB UINT32_C(8)
#define HFS_EDITION_OP_V22_BACKUP_RESTORE UINT32_C(9)
#define HFS_EDITION_OP_V22_RECOVER_QUORUM UINT32_C(10)
#define HFS_EDITION_OP_V22_CREDENTIAL_ROTATION UINT32_C(11)
#define HFS_EDITION_OP_V22_EXISTING_MEMBERSHIP_IO UINT32_C(12)
#define HFS_EDITION_OP_V22_ACTIVATE_WAVE6_FEATURES UINT32_C(13)
#define HFS_EDITION_OP_V22_HFPT_RESTRIPE UINT32_C(14)
#define HFS_EDITION_OP_V22_HFPT_APPEND_Q UINT32_C(15)
#define HFS_EDITION_OP_V22_HFPT_DROP_Q UINT32_C(16)
#define HFS_EDITION_OP_V22_HFPT_CELL_MOVE UINT32_C(17)
#define HFS_EDITION_OP_V22_ADD_FEDERATED_CELL UINT32_C(18)
#define HFS_EDITION_OP_V22_MIGRATE_LEGACY_5_TO_7_PRODUCT UINT32_C(19)

typedef uint32_t hfs_edition_outcome_v22;
#define HFS_EDITION_V22_ADMITTED UINT32_C(1)
#define HFS_EDITION_V22_ENTERPRISE_REQUIRED UINT32_C(2)
#define HFS_EDITION_V22_REJECTED_POLICY UINT32_C(3)

typedef uint32_t hfs_edition_reason_v22;
#define HFS_EDITION_V22_REASON_NONE UINT32_C(0)
#define HFS_EDITION_V22_REASON_ENTITLEMENT_REQUIRED UINT32_C(1)
#define HFS_EDITION_V22_REASON_ENTITLEMENT_EXPIRED UINT32_C(2)
#define HFS_EDITION_V22_REASON_CLUSTER_UUID_MISMATCH UINT32_C(3)
#define HFS_EDITION_V22_REASON_LICENSED_CEILING UINT32_C(4)
#define HFS_EDITION_V22_REASON_QUALIFICATION_CEILING UINT32_C(5)
#define HFS_EDITION_V22_REASON_FEATURE_UNAUTHORIZED UINT32_C(6)
#define HFS_EDITION_V22_REASON_GEOMETRY_INVALID UINT32_C(7)

typedef uint8_t hfs_edition_tier_v22;
#define HFS_EDITION_TIER_V22_COMMUNITY_2_TO_4 UINT8_C(1)
#define HFS_EDITION_TIER_V22_LEGACY_ENTERPRISE_5_TO_7 UINT8_C(2)
#define HFS_EDITION_TIER_V22_WAVE6_SINGLE_CELL UINT8_C(3)
#define HFS_EDITION_TIER_V22_WAVE6_FEDERATED UINT8_C(4)

typedef struct hfs_edition_scale_counters_v22 {
  uint64_t current_storage_nodes;
  uint64_t proposed_storage_nodes;
  uint64_t committed_high_water_storage_nodes;
  uint64_t current_federated_cells;
  uint64_t proposed_federated_cells;
  uint64_t committed_high_water_cells;
  uint64_t cell_scoped_devices;
  uint64_t cell_scoped_objects;
  uint64_t aggregate_cluster_devices;
  uint64_t aggregate_cluster_objects;
} hfs_edition_scale_counters_v22;

typedef struct hfs_edition_geometry_v22 {
  uint8_t dimensions;
  uint8_t axis_bits[6];
  uint8_t axis_parity[6];
  uint8_t reserved_zero[3];
  uint32_t shard_bytes;
  uint32_t reserved_u32;
} hfs_edition_geometry_v22;

typedef struct hfs_edition_request_v22 {
  uint32_t struct_size;
  uint32_t abi_version;
  hfs_edition_operation_v22 operation;
  uint32_t flags;
  uint64_t topology_epoch;
  uint64_t roster_epoch;
  uint64_t current_committed_features;
  uint64_t proposed_committed_features;
  uint64_t evaluation_unix_s;
  uint8_t net_expansion;
  uint8_t continuity_operation;
  uint8_t replaced_identity_fenced;
  uint8_t require_qualified_profile;
  uint32_t reserved0;
  uint8_t cluster_uuid[16];
  uint8_t target_cell_uuid[16];
  uint8_t old_membership_root[32];
  uint8_t new_membership_root[32];
  uint8_t federation_directory_root[32];
  hfs_edition_scale_counters_v22 counters;
  hfs_edition_geometry_v22 target_geometry;
  uint32_t old_identity_length;
  uint32_t new_identity_length;
  uint8_t old_identity[128];
  uint8_t new_identity[128];
  uint8_t reserved[32];
} hfs_edition_request_v22;

typedef struct hfs_edition_decision_v22 {
  uint32_t struct_size;
  uint32_t abi_version;
  hfs_edition_outcome_v22 outcome;
  hfs_edition_reason_v22 reason;
  uint16_t rejection_code;
  hfs_edition_tier_v22 edition_tier;
  uint8_t qualified_release_profile;
  uint32_t reserved0;
  uint64_t licensed_storage_node_ceiling;
  uint64_t licensed_cell_ceiling;
  uint64_t validated_qualification_ceiling;
  uint64_t authorized_feature_mask;
  uint64_t entitlement_expires_at_unix_s;
  uint8_t reserved[32];
} hfs_edition_decision_v22;

typedef int32_t (*hfs_edition_decide_v22_fn)(
    void* context, const hfs_edition_request_v22* request,
    hfs_edition_decision_v22* decision);

typedef struct hfs_edition_extension_v22 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t flags;
  uint32_t reserved0;
  void* context;
  hfs_edition_decide_v22_fn decide;
  uint8_t reserved[32];
} hfs_edition_extension_v22;

#define HFS_EDITION_SCALE_COUNTERS_V22_SIZE ((uint32_t)sizeof(hfs_edition_scale_counters_v22))
#define HFS_EDITION_GEOMETRY_V22_SIZE ((uint32_t)sizeof(hfs_edition_geometry_v22))
#define HFS_EDITION_REQUEST_V22_SIZE ((uint32_t)sizeof(hfs_edition_request_v22))
#define HFS_EDITION_DECISION_V22_SIZE ((uint32_t)sizeof(hfs_edition_decision_v22))
#define HFS_EDITION_EXTENSION_V22_SIZE ((uint32_t)sizeof(hfs_edition_extension_v22))

HFS_STATIC_ASSERT(sizeof(hfs_edition_scale_counters_v22) == 80, "scale counters v22 size");
HFS_STATIC_ASSERT(sizeof(hfs_edition_geometry_v22) == 24, "geometry v22 size");
HFS_STATIC_ASSERT(sizeof(hfs_edition_request_v22) == 592, "request v22 size");
HFS_STATIC_ASSERT(sizeof(hfs_edition_decision_v22) == 96, "decision v22 size");
HFS_STATIC_ASSERT(sizeof(hfs_edition_extension_v22) == (16 + 2 * sizeof(void*) + 32), "ext v22 size");
HFS_STATIC_ASSERT(offsetof(hfs_edition_request_v22, topology_epoch) == 16, "topology_epoch off");
HFS_STATIC_ASSERT(offsetof(hfs_edition_request_v22, cluster_uuid) == 64, "cluster_uuid off");
HFS_STATIC_ASSERT(offsetof(hfs_edition_request_v22, old_membership_root) == 96, "old_root off");
HFS_STATIC_ASSERT(offsetof(hfs_edition_request_v22, counters) == 192, "counters off");
HFS_STATIC_ASSERT(offsetof(hfs_edition_request_v22, target_geometry) == 272, "geometry off");
HFS_STATIC_ASSERT(offsetof(hfs_edition_request_v22, old_identity) == 304, "old_identity off");
HFS_STATIC_ASSERT(offsetof(hfs_edition_decision_v22, licensed_storage_node_ceiling) == 24, "ceiling off");

#ifdef __cplusplus
}
#endif

#endif
