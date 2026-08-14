hfs_add_cpp_module(
  NAME session_contract
  TYPE TEST
  SOURCES session_contract_test.cc
  MODULE_DEPENDENCIES session
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.session_contract
    PROPERTIES LABELS "cpp;unit;session-model;durability;fencing" TIMEOUT 30
  )
endif()
