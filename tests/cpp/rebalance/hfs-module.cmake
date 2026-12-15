hfs_add_cpp_module(
  NAME rebalance_contract
  TYPE TEST
  SOURCES rebalance_contract_test.cc
  MODULE_DEPENDENCIES rebalance locator_journal format wal crypto platform_ports
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.rebalance_contract
    PROPERTIES LABELS "cpp;unit;rebalance;relocation;restart"
               TIMEOUT 60
  )
endif()
