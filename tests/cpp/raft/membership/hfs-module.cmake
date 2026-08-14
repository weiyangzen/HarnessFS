hfs_add_cpp_module(
  NAME raft_membership_contract
  TYPE TEST
  SOURCES membership_contract_test.cc
  MODULE_DEPENDENCIES raft_membership
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raft_membership_contract
    PROPERTIES LABELS "cpp;unit;raft;membership;Raft-fault" TIMEOUT 30
  )
endif()
