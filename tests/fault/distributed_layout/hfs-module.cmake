hfs_add_cpp_module(
  NAME distributed_cold_loss_matrix
  TYPE TEST
  SOURCES cold_loss_matrix_test.cc
  MODULE_DEPENDENCIES distributed_cold
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.distributed_cold_loss_matrix
    PROPERTIES LABELS "cpp;fault;distributed-layout" TIMEOUT 30
  )
endif()
