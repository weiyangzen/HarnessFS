hfs_add_cpp_module(
  NAME client_statfs_contract
  TYPE TEST
  SOURCES statfs_contract_test.cc
  MODULE_DEPENDENCIES client_statfs
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_statfs_contract
    PROPERTIES LABELS "cpp;unit;client-statfs;capacity" TIMEOUT 30
  )
endif()
