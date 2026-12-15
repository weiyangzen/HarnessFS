if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME store_recovery
    TYPE STATIC_LIBRARY
    SOURCES recovery.cc
    MODULE_DEPENDENCIES store_index store_segment wal format
  )
  target_include_directories(
    hfs_store_recovery
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
