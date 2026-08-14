hfs_add_cpp_module(
  NAME rpc_transport_contract
  TYPE TEST
  SOURCES transport_contract_test.cc
  MODULE_DEPENDENCIES rpc_frame rpc_transport rpc_version
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.rpc_transport_contract
    PROPERTIES LABELS "cpp;unit;rpc-transport" TIMEOUT 30
  )
endif()
