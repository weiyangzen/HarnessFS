hfs_add_cpp_module(
  NAME capability_fencing_contract
  TYPE TEST
  SOURCES fencing_contract_test.cc
  MODULE_DEPENDENCIES capability_fencing capability_token crypto wal platform_ports
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.capability_fencing_contract
    PROPERTIES LABELS "cpp;unit;capability;fencing;write-epoch" TIMEOUT 30
  )
endif()
