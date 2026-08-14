hfs_add_cpp_module(
  NAME client_namespace_ops_contract
  TYPE TEST
  SOURCES namespace_ops_contract_test.cc
  MODULE_DEPENDENCIES client_namespace_ops
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_namespace_ops_contract
    PROPERTIES LABELS "cpp;unit;client-namespace;fuse" TIMEOUT 30
  )
endif()
