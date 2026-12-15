hfs_add_cpp_module(
  NAME repair_reconstruction_contract
  TYPE TEST
  SOURCES reconstruction_contract_test.cc
  MODULE_DEPENDENCIES repair_reconstruction repair_verify codec platform_ports wal crypto format
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.repair_reconstruction_contract
    PROPERTIES LABELS "cpp;unit;repair;reconstruction;restart" TIMEOUT 60
  )
endif()
