hfs_add_cpp_module(
  NAME client_core_contract
  TYPE TEST
  SOURCES client_core_contract_test.cc
  MODULE_DEPENDENCIES client_core client_mount
)

hfs_add_cpp_module(
  NAME perf001_fastpath_contract
  TYPE TEST
  SOURCES perf001_fastpath_contract_test.cc
  MODULE_DEPENDENCIES
    client_core
    client_mount
    client_namespace_ops
    cluster
    platform_ports
    daemon_queues
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_core_contract
    cpp.perf001_fastpath_contract
    PROPERTIES LABELS "cpp;unit;client-core;fuse" TIMEOUT 30
  )
endif()
