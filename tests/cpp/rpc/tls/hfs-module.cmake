hfs_add_cpp_module(
  NAME rpc_tls_contract
  TYPE TEST
  SOURCES tls_contract_test.cc
  MODULE_DEPENDENCIES rpc_frame rpc_service rpc_tls rpc_version crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  if(TARGET OpenSSL::SSL)
    target_link_libraries(hfs_rpc_tls_contract PRIVATE OpenSSL::SSL)
  endif()
  set_tests_properties(
    cpp.rpc_tls_contract
    PROPERTIES LABELS "cpp;unit;rpc-tls" TIMEOUT 30
  )
endif()
