hfs_add_cpp_module(
  NAME rpc_transport_contract
  TYPE TEST
  SOURCES transport_contract_test.cc
  MODULE_DEPENDENCIES
    platform_ports
    rpc_frame
    rpc_service
    rpc_tls
    rpc_transport
    rpc_version
    crypto
    cluster
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  find_package(Threads REQUIRED)
  target_link_libraries(hfs_rpc_transport_contract PRIVATE Threads::Threads)
  if(TARGET OpenSSL::SSL)
    target_link_libraries(hfs_rpc_transport_contract PRIVATE OpenSSL::SSL)
  endif()
  set_tests_properties(
    cpp.rpc_transport_contract
    PROPERTIES LABELS "cpp;unit;rpc-transport" TIMEOUT 30
  )
endif()
