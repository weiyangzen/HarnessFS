hfs_add_cpp_module(
  NAME repair_scheduler_contract
  TYPE TEST
  SOURCES scheduler_contract_test.cc
  MODULE_DEPENDENCIES repair_scheduler repair_reconstruction repair_verify codec platform_ports wal crypto format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.repair_scheduler_contract
    PROPERTIES LABELS "cpp;unit;repair;scheduler;resource-limit;restart" TIMEOUT 60
  )
endif()
