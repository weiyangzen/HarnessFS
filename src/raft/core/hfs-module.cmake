if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME raft_core
    TYPE STATIC_LIBRARY
    SOURCES core.cc
    MODULE_DEPENDENCIES wal
  )
  target_include_directories(
    hfs_raft_core
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
