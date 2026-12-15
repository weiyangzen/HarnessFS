hfs_add_cpp_module(
  NAME repair_throttle_contract
  TYPE TEST
  SOURCES throttle_contract_test.cc
  MODULE_DEPENDENCIES repair_throttle repair_scheduler platform_ports
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.repair_throttle_contract
    PROPERTIES LABELS "cpp;unit;repair;throttle" TIMEOUT 30
  )
endif()
