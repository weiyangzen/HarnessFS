hfs_add_cpp_module(
  NAME raft_fault_matrix
  TYPE TEST
  SOURCES raft_fault_matrix_test.cc
  MODULE_DEPENDENCIES raft_checkpoint raft_membership
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raft_fault_matrix
    PROPERTIES LABELS "cpp;fault;raft;membership;checkpoint;Raft-fault"
               TIMEOUT 30
  )
endif()
