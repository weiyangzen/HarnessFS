hfs_add_cpp_module(
  NAME namespace_quota_contract
  TYPE TEST
  SOURCES quota_contract_test.cc
  MODULE_DEPENDENCIES namespace_quota namespace_attributes namespace_handles namespace_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.namespace_quota_contract
    PROPERTIES LABELS "cpp;unit;namespace;quota;durability;retry" TIMEOUT 30
  )
endif()
