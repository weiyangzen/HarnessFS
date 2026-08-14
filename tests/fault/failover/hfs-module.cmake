hfs_add_cpp_module(
  NAME failover_history_matrix
  TYPE TEST
  SOURCES failover_history_matrix_test.cc
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.failover_history_matrix
    PROPERTIES
      LABELS "cpp;fault;failover;partition;election;reconnection;minority-refusal"
      TIMEOUT 30
  )
endif()
