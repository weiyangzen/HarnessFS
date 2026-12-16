hfs_add_cpp_module(
  NAME disaster_quorum_salvage_contract
  TYPE TEST
  SOURCES quorum_salvage_contract_test.cc
  MODULE_DEPENDENCIES
    restore
    raft_group
    store_target
)

if(HFS_ENABLE_CPP AND HFS_BUILD_TESTING)
  target_include_directories(
    hfs_disaster_quorum_salvage_contract
    PRIVATE "${HFS_REPOSITORY_ROOT}/include"
  )
  set_tests_properties(
    cpp.disaster_quorum_salvage_contract
    PROPERTIES LABELS "cpp;unit;restore;quorum-salvage;disaster-recovery;fencing-fault"
               TIMEOUT 60
  )
endif()
