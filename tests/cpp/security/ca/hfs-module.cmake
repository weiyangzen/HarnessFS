hfs_add_cpp_module(
  NAME security_ca_contract
  TYPE TEST
  SOURCES ca_contract_test.cc
  MODULE_DEPENDENCIES raft_core security_ca
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.security_ca_contract
    PROPERTIES LABELS "cpp;unit;security;ca;raft;rotation" TIMEOUT 30
  )
endif()
