hfs_add_cpp_module(
  NAME failover_history_matrix
  TYPE TEST
  SOURCES failover_history_matrix_test.cc
  MODULE_DEPENDENCIES
    raft_core
    raft_membership
    raft_checkpoint
    cluster_harness
    format
    crypto
    wal
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_failover_history_matrix
    PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.failover_history_matrix
    PROPERTIES
      LABELS "cpp;fault;failover;partition;election;reconnection;minority-refusal"
      TIMEOUT 60
  )
endif()
