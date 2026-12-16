hfs_add_cpp_module(
  NAME raft_fault_matrix
  TYPE TEST
  SOURCES raft_fault_matrix_test.cc
  MODULE_DEPENDENCIES
    raft_core
    raft_checkpoint
    raft_membership
    cluster_harness
    format
    crypto
    wal
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_raft_fault_matrix
    PRIVATE "${HFS_REPOSITORY_ROOT}" "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.raft_fault_matrix
    PROPERTIES LABELS "cpp;fault;raft;membership;checkpoint;Raft-fault"
               TIMEOUT 60
  )
endif()
