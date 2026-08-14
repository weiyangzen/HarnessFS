hfs_add_cpp_module(
  NAME raft_core_contract
  TYPE TEST
  SOURCES raft_core_contract_test.cc
  MODULE_DEPENDENCIES raft_core
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raft_core_contract
    PROPERTIES LABELS "cpp;unit;raft;durability;election" TIMEOUT 30
  )
endif()
