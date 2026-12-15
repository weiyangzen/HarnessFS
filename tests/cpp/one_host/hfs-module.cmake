hfs_add_cpp_module(
  NAME one_host_contract
  TYPE TEST
  SOURCES one_host_contract_test.cc
  MODULE_DEPENDENCIES
    one_host store_target store_recovery store_index store_segment
    locator_journal crypto format platform_ports wal
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.one_host_contract
    PROPERTIES LABELS "cpp;unit;one-host;storage-restart" TIMEOUT 60
  )
endif()
