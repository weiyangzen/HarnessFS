hfs_add_cpp_module(
  NAME client_security_contract
  TYPE TEST
  SOURCES security_contract_test.cc
  MODULE_DEPENDENCIES client_security
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_security_contract
    PROPERTIES LABELS "cpp;unit;client-security;posix;acl;xattr" TIMEOUT 30
  )
endif()
