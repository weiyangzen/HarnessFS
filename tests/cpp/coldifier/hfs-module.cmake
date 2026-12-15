hfs_add_cpp_module(
  NAME coldifier_contract
  TYPE TEST
  SOURCES coldifier_contract_test.cc
  MODULE_DEPENDENCIES coldifier codec format platform_ports wal crypto daemon_queues
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.coldifier_contract
    PROPERTIES LABELS "cpp;unit;coldifier;coldifier-fault;restart" TIMEOUT 120
  )
endif()
