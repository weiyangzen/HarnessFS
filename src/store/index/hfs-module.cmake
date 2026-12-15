if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME store_index
    TYPE STATIC_LIBRARY
    SOURCES index.cc
    MODULE_DEPENDENCIES store_segment wal crypto format
  )
  target_include_directories(
    hfs_store_index
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
