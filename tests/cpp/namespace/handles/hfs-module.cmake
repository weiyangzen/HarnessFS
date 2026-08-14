hfs_add_cpp_module(
  NAME namespace_handles_contract
  TYPE TEST
  SOURCES handles_contract_test.cc
  MODULE_DEPENDENCIES namespace_handles
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.namespace_handles_contract
    PROPERTIES LABELS "cpp;unit;namespace;handles;generation" TIMEOUT 30
  )
endif()
