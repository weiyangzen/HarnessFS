hfs_add_cpp_module(
  NAME client_core_contract
  TYPE TEST
  SOURCES client_core_contract_test.cc
  MODULE_DEPENDENCIES client_core client_mount
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_core_contract
    PROPERTIES LABELS "cpp;unit;client-core;fuse" TIMEOUT 30
  )
endif()
