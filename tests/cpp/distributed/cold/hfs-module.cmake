hfs_add_cpp_module(
  NAME distributed_cold_contract
  TYPE TEST
  SOURCES cold_contract_test.cc
  MODULE_DEPENDENCIES
    distributed_cold distributed_hot codec placement metrics capability_authorization
    rpc_transport store_target
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.distributed_cold_contract
    PROPERTIES LABELS "cpp;unit;distributed-layout" TIMEOUT 30
  )
endif()
