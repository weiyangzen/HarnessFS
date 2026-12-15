hfs_add_cpp_module(
  NAME repair_replacement_contract
  TYPE TEST
  SOURCES replacement_contract_test.cc
  MODULE_DEPENDENCIES repair_replacement repair_reconstruction repair_verify codec platform_ports wal crypto format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.repair_replacement_contract
    PROPERTIES LABELS "cpp;unit;repair;replacement;plan-first;restart"
               TIMEOUT 60
  )
endif()
