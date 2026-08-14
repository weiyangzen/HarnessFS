hfs_add_cpp_module(
  NAME fencing_fault_matrix
  TYPE TEST
  SOURCES fencing_fault_matrix_test.cc
  MODULE_DEPENDENCIES capability_fencing capability_token
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.fencing_fault_matrix
    PROPERTIES LABELS "cpp;fault;capability;fencing;fencing-fault" TIMEOUT 30
  )
endif()
