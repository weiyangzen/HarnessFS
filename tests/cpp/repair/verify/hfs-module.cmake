hfs_add_cpp_module(
  NAME repair_verify_contract
  TYPE TEST
  SOURCES verify_contract_test.cc
  MODULE_DEPENDENCIES repair_verify codec platform_ports crypto format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.repair_verify_contract
    PROPERTIES LABELS "cpp;unit;repair;source-verification" TIMEOUT 30
  )
endif()
