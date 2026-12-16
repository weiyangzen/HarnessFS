hfs_add_cpp_module(
  NAME ha_cluster_fault_suite
  TYPE TEST
  SOURCES ha_cluster_fault_suite_test.cc
  MODULE_DEPENDENCIES
    raft_core
    raft_membership
    raft_checkpoint
    distributed_cold
    storage_target
    locator_journal
    capability_authorization
    codec
    placement
    restore_quorum_salvage
    cluster_harness
    format
    crypto
    wal
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_ha_cluster_fault_suite
    PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
  )
  add_dependencies(hfs_ha_cluster_fault_suite hfs_hfs hfs_hfsd)
  set_tests_properties(
    cpp.ha_cluster_fault_suite
    PROPERTIES
      LABELS "cpp;fault;ha;jepsen;linearizability;dm-flakey;netns"
      TIMEOUT 240
      ENVIRONMENT
        "HFS_HFSD=$<TARGET_FILE:hfs_hfsd>;HFS_CLI=$<TARGET_FILE:hfs_hfs>"
  )
endif()
