if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME raft_group
    TYPE STATIC_LIBRARY
    SOURCES
      raft_rpc.cc
      raft_group.cc
    MODULE_DEPENDENCIES raft_core raft_checkpoint raft_membership wal crypto platform_ports cluster
  )
  target_include_directories(
    hfs_raft_group
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()