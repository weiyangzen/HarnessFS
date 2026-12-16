hfs_add_cpp_module(
  NAME client_passthrough_contract
  TYPE TEST
  SOURCES passthrough_contract_test.cc
  MODULE_DEPENDENCIES
    client_passthrough
    client_core
    crypto
    platform_ports
    daemon_queues
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_passthrough_contract
    PROPERTIES LABELS "cpp;unit;client-passthrough;fast-path" TIMEOUT 30
  )
endif()
