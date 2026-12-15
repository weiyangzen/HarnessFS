hfs_add_cpp_module(
  NAME security_identity_contract
  TYPE TEST
  SOURCES identity_contract_test.cc
  MODULE_DEPENDENCIES security_ca security_identity crypto rpc_tls
  LOCKED_DEPENDENCIES openssl
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.security_identity_contract
    PROPERTIES LABELS "cpp;unit;security;identity;revocation" TIMEOUT 30
  )
endif()
