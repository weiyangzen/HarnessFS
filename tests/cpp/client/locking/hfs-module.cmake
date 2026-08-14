hfs_add_cpp_module(
  NAME client_locking_contract
  TYPE TEST
  SOURCES locking_contract_test.cc
  MODULE_DEPENDENCIES client_locking
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.client_locking_contract
    PROPERTIES LABELS "cpp;unit;client-locking;fencing" TIMEOUT 30
  )
endif()
