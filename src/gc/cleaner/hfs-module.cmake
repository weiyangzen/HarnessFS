if(HFS_ENABLE_CPP)
  hfs_add_cpp_module(
    NAME gc_cleaner
    TYPE STATIC_LIBRARY
    SOURCES cleaner.cc
    MODULE_DEPENDENCIES store_index store_segment store_recovery crypto wal platform_ports format
  )
  target_include_directories(
    hfs_gc_cleaner
    PUBLIC "${HFS_REPOSITORY_ROOT}/include"
  )
endif()
