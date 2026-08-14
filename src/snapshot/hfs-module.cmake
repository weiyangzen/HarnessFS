if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME snapshot
    TYPE STATIC_LIBRARY
    SOURCES snapshot.cc
    MODULE_DEPENDENCIES manifest
  )
  target_include_directories(
    hfs_snapshot
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
