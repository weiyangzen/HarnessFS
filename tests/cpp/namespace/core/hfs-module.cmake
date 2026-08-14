hfs_add_cpp_module(
  NAME namespace_core_contract
  TYPE TEST
  SOURCES namespace_core_contract_test.cc
  MODULE_DEPENDENCIES namespace_core client_namespace_backend client_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.namespace_core_contract
    PROPERTIES LABELS "cpp;unit;namespace;mvcc;raft" TIMEOUT 30
  )
endif()
