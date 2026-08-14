hfs_add_cpp_module(
  NAME namespace_attributes_contract
  TYPE TEST
  SOURCES attributes_contract_test.cc
  MODULE_DEPENDENCIES namespace_attributes namespace_handles namespace_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.namespace_attributes_contract
    PROPERTIES LABELS "cpp;unit;namespace;attributes;xattr;acl" TIMEOUT 30
  )
endif()
