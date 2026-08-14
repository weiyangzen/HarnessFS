hfs_add_cpp_module(
  NAME rpc_tls_contract
  TYPE TEST
  SOURCES tls_contract_test.cc
  MODULE_DEPENDENCIES rpc_frame rpc_service rpc_tls rpc_version
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.rpc_tls_contract
    PROPERTIES LABELS "cpp;unit;rpc-tls" TIMEOUT 30
  )
endif()
