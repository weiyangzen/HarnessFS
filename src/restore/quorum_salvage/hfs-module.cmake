if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME restore_quorum_salvage
    TYPE STATIC_LIBRARY
    SOURCES quorum_salvage.cc
    MODULE_DEPENDENCIES
      raft_checkpoint
      raft_core
      platform_ports
      cluster
      wal
      crypto
  )
  target_include_directories(
    hfs_restore_quorum_salvage
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
