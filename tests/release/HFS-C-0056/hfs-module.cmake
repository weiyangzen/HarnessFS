hfs_add_cpp_module(
  NAME quorum_recovery_contract
  TYPE TEST
  SOURCES quorum_recovery_contract_test.cc recovery.cc
  MODULE_DEPENDENCIES manifest raft_checkpoint raft_membership
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.quorum_recovery_contract
    PROPERTIES LABELS "cpp;unit;raft;recovery;disaster-recovery;Raft-fault"
               TIMEOUT 30
  )
endif()
