hfs_add_cpp_module(
  NAME distributed_hot_contract
  TYPE TEST
  SOURCES hot_contract_test.cc
  MODULE_DEPENDENCIES
    distributed_hot placement metrics capability_authorization
    rpc_transport rpc_tls rpc_service rpc_frame rpc_version crypto store_target
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  find_package(Threads REQUIRED)
  target_link_libraries(hfs_distributed_hot_contract PRIVATE Threads::Threads)
  if(TARGET OpenSSL::SSL)
    target_link_libraries(hfs_distributed_hot_contract PRIVATE OpenSSL::SSL)
  endif()
  set_tests_properties(cpp.distributed_hot_contract PROPERTIES LABELS "cpp;unit;distributed-layout" TIMEOUT 30)
endif()
