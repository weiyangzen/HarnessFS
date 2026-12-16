if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME raft_w6
    TYPE STATIC_LIBRARY
    SOURCES
      certified_authority.cc
    MODULE_DEPENDENCIES
      raft_group
      raft_core
      raft_checkpoint
      raft_membership
      wal
      crypto
      platform_ports
      cluster
  )
  target_include_directories(
    hfs_raft_w6
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
