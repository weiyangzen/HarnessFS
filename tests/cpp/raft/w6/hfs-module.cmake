hfs_add_cpp_module(
  NAME raft_w6_contract
  TYPE TEST
  SOURCES
    certified_authority_contract_test.cc
  MODULE_DEPENDENCIES
    raft_w6
    raft_group
    raft_core
    raft_checkpoint
    raft_membership
    wal
    crypto
    platform_ports
    cluster
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  set_tests_properties(
    cpp.raft_w6_contract
    PROPERTIES LABELS "cpp;unit;w6;ha;raft" TIMEOUT 90
  )
endif()
