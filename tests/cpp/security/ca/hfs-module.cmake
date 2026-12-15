hfs_add_cpp_module(
  NAME security_ca_contract
  TYPE TEST
  SOURCES ca_contract_test.cc
  MODULE_DEPENDENCIES security_ca platform_ports crypto rpc_tls
  LOCKED_DEPENDENCIES openssl
)

hfs_add_cpp_module(
  NAME security_x509_ca
  TYPE TEST
  SOURCES x509_ca_security_test.cc
  MODULE_DEPENDENCIES security_ca platform_ports crypto rpc_tls rpc_transport
  LOCKED_DEPENDENCIES openssl
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.security_ca_contract
    cpp.security_x509_ca
    PROPERTIES LABELS "cpp;unit;security;ca;rotation" TIMEOUT 60
  )
endif()
