hfs_add_cpp_module(
  NAME capability_token_contract
  TYPE TEST
  SOURCES token_contract_test.cc
  MODULE_DEPENDENCIES capability_token crypto wal platform_ports security_ca
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.capability_token_contract
    PROPERTIES LABELS "cpp;unit;capability;token;signature" TIMEOUT 30
  )
endif()
