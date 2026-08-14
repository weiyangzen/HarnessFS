if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME raft_checkpoint
    TYPE STATIC_LIBRARY
    SOURCES checkpoint.cc
    MODULE_DEPENDENCIES raft_core
  )
  target_include_directories(
    hfs_raft_checkpoint
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
