hfs_add_cpp_module(
  NAME manifest_contract
  TYPE TEST
  SOURCES manifest_contract_test.cc
  MODULE_DEPENDENCIES manifest format namespace_core platform_ports crypto
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.manifest_contract
    PROPERTIES LABELS "cpp;unit;manifest;protection;manifest-fault" TIMEOUT 30
  )
endif()
