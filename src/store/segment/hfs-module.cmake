if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME store_segment
    TYPE STATIC_LIBRARY
    SOURCES segment.cc
    MODULE_DEPENDENCIES wal crypto
  )
  target_include_directories(
    hfs_store_segment
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
