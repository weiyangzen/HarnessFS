hfs_add_cpp_module(
  NAME repair_scrub_contract
  TYPE TEST
  SOURCES scrub_contract_test.cc
  MODULE_DEPENDENCIES repair_scrub repair_verify codec platform_ports wal crypto format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.repair_scrub_contract
    PROPERTIES LABELS "cpp;unit;repair;scrub" TIMEOUT 30
  )
endif()
