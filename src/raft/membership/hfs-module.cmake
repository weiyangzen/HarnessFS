if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME raft_membership
    TYPE STATIC_LIBRARY
    SOURCES membership.cc
    MODULE_DEPENDENCIES raft_core edition_community crypto
  )
  target_include_directories(
    hfs_raft_membership
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
