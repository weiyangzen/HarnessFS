hfs_add_cpp_module(
  NAME raft_checkpoint_contract
  TYPE TEST
  SOURCES checkpoint_contract_test.cc
  MODULE_DEPENDENCIES raft_checkpoint
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raft_checkpoint_contract
    PROPERTIES LABELS "cpp;unit;raft;checkpoint;recovery;Raft-fault" TIMEOUT 30
  )
endif()
