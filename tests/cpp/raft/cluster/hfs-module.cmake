if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  hfs_add_cpp_module(
    NAME multi_voter_raft_contract
    TYPE TEST
    SOURCES multi_voter_raft_contract_test.cc
    MODULE_DEPENDENCIES raft_group raft_core raft_checkpoint raft_membership wal crypto platform_ports edition_community cluster
  )
  target_include_directories(
    hfs_multi_voter_raft_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.multi_voter_raft_contract
    PROPERTIES LABELS "cpp;unit;raft;cluster;ha;Raft-fault"
  )
endif()