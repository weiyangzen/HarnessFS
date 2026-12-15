hfs_add_cpp_module(
  NAME capability_authorization_contract
  TYPE TEST
  SOURCES authorization_contract_test.cc
  MODULE_DEPENDENCIES capability_authorization capability_token session crypto wal platform_ports security_ca
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.capability_authorization_contract
    PROPERTIES LABELS "cpp;unit;capability;authorization;default-deny" TIMEOUT 30
  )
endif()
